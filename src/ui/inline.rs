//! The inline chat screen (`/ui inline`, `--ui inline`).
//!
//! A ratatui inline viewport of [`AREA_ROWS`] rows sits at the bottom of the
//! terminal. Finished messages are written above it with `insert_before`, so
//! they become part of the terminal's own scrollback and the mouse wheel,
//! selecting and copying work as in any other program. Only the viewport is
//! redrawn: messages still on their way, the input box, a panel
//! (commands while you type `/`, chats with Ctrl+K, or the dialog in progress)
//! and a status line. One chat is shown at a time; switching to another prints
//! its recent history.
//!
//! Everything but the drawing (commands, dialogs' keys, alerts, settings) is
//! the classic screen's [`App`].

use std::collections::HashSet;

use ratatui::backend::Backend;
use ratatui::widgets::Widget;
use ratatui::{Terminal, TerminalOptions, Viewport};

use super::*;

/// Rows of the area at the bottom.
const AREA_ROWS: u16 = 15;
/// Rows for the panel, its title row included.
const PANEL_ROWS: u16 = 7;
/// Rows for banners and messages still on their way (the activity line comes
/// on top).
const LIVE_ROWS: usize = 3;
/// Messages printed when a chat is opened.
const HISTORY_SHOWN: usize = 30;
/// Keys, as `/help` shows them on this screen.
const KEYS: &[(&str, &str)] = &[
    ("Ctrl+K", en!("switch chat")),
    ("Ctrl+O", en!("copy a link from this chat")),
    ("Ctrl+V", en!("paste")),
    ("/ then Tab", en!("pick a command; Tab completes it")),
    ("Alt+Enter", en!("new line in a message")),
    (en!("mouse wheel"), en!("scroll back through the conversation")),
];

fn dim() -> Style {
    Style::new().fg(Color::DarkGray)
}

/// Whether a message is final, so it can go into the scrollback (which can't
/// be changed afterwards). Until then it's shown above the input box.
fn settled(m: &StoredMessage) -> bool {
    match &m.file {
        Some(f) => !matches!(f.state, FileState::Sending | FileState::Receiving),
        None => !(m.outgoing && m.status == MsgStatus::Queued),
    }
}

fn not_blank(l: &Line) -> bool {
    l.spans.iter().any(|s| !s.content.trim().is_empty())
}

/// At most `rows` of `lines`, keeping `focus` in view.
fn window<T>(lines: Vec<T>, rows: usize, focus: usize) -> Vec<T> {
    let start = (focus + 1).saturating_sub(rows).min(lines.len().saturating_sub(rows));
    lines.into_iter().skip(start).take(rows).collect()
}

/// The Ctrl+K chat switcher.
struct Switcher {
    query: String,
    sel: usize,
}

struct Inline {
    /// Whether a chat (or the welcome) has been printed yet.
    opened: bool,
    /// The chat whose messages are in the scrollback.
    chat: Option<LocalId>,
    /// Messages of that chat already printed.
    printed: HashSet<LocalId>,
    last_path: Option<Path>,
    menu_sel: usize,
    switcher: Option<Switcher>,
    /// Lines waiting to be printed into the scrollback.
    out: Vec<Line<'static>>,
    width: u16,
}

impl Inline {
    fn new(width: u16) -> Self {
        Self {
            opened: false,
            chat: None,
            printed: HashSet::new(),
            last_path: None,
            menu_sel: 0,
            switcher: None,
            out: Vec::new(),
            width,
        }
    }

    fn print(&mut self, lines: impl IntoIterator<Item = Line<'static>>) {
        self.out.extend(lines);
    }

    /// Plain text, wrapped to the screen, paragraphs split at `\n`.
    fn print_text(&mut self, text: &str, style: Style) {
        let width = (self.width as usize).saturating_sub(2).max(10);
        for para in text.split('\n') {
            for row in wrap(para, width) {
                self.out.push(Line::styled(format!(" {row}"), style));
            }
        }
    }

    /// Write what's waiting into the scrollback, above the input area.
    fn flush<B: Backend>(&mut self, terminal: &mut Terminal<B>, theme: &theme::Theme) -> Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        let lines = std::mem::take(&mut self.out);
        let height = u16::try_from(lines.len()).unwrap_or(u16::MAX);
        terminal
            .insert_before(height, |buf| {
                Paragraph::new(lines).render(buf.area, buf);
                theme.apply(buf);
            })
            .map_err(|e| anyhow::anyhow!("drawing failed: {e}"))
    }

    fn print_banner(&mut self, app: &App) {
        let me = clean(&app.engine.display_name());
        let who = if me.is_empty() { String::new() } else { tr!("  \u{00B7}  you are {me}", me) };
        self.print([
            Line::from(vec![
                Span::styled(tr!(" smail"), Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                Span::styled(tr!("{who}  \u{00B7}  Tor: {mode}", mode = app.settings.tor.describe(), who), dim()),
            ]),
            Line::styled(
                tr!(" Type a message and press Enter.  / for commands  \u{00B7}  Ctrl+K switches chats"),
                dim(),
            ),
        ]);
    }

    /// Bring the scrollback up to date: dialogs that only show something,
    /// the open chat, and messages that have settled.
    fn sync(&mut self, app: &mut App) {
        loop {
            match app.modal.take() {
                Some(Modal::Help) => {
                    self.print([Line::raw(""), Line::styled(tr!(" Commands"), Style::new().fg(Color::Cyan))]);
                    self.print(help_lines(KEYS));
                }
                Some(Modal::MyCode) => {
                    let width = (self.width as usize).saturating_sub(2).max(16);
                    let lines = app.code_lines(true, false, width);
                    self.print(lines);
                }
                Some(Modal::Warning(w)) => {
                    self.print([Line::raw("")]);
                    let style = Style::new().fg(Color::Red).add_modifier(Modifier::BOLD);
                    self.print_text(&format!("{} {w}", app.g.warn), style);
                }
                other => {
                    app.modal = other;
                    break;
                }
            }
            app.show_next_warning();
        }
        if !self.opened || self.chat != app.selected {
            self.open_chat(app);
        }
        let them = app.selected.map(|id| app.chat_name(&id)).unwrap_or_default();
        let fresh: Vec<StoredMessage> =
            app.messages.iter().filter(|m| settled(m) && !self.printed.contains(&m.id)).cloned().collect();
        for m in fresh {
            let lines = app.message_lines(&m, &them, self.width as usize, &mut self.last_path, true);
            self.print(lines);
            self.printed.insert(m.id);
        }
    }

    /// Print the chat that is now selected: a heading and its recent history.
    fn open_chat(&mut self, app: &App) {
        self.opened = true;
        self.chat = app.selected;
        self.printed.clear();
        self.last_path = None;
        let Some(id) = app.selected else {
            if app.contacts.is_empty() {
                self.print([
                    Line::raw(""),
                    Line::raw(tr!("  Welcome to smail.")),
                    Line::raw(tr!("  1. Type /code and share your contact code with a friend.")),
                    Line::raw(tr!("  2. Paste theirs with /add <code>, or accept their request (/requests).")),
                    Line::raw(tr!("  3. Type /verify and compare the words, ideally on a call or in person.")),
                ]);
            }
            return;
        };
        let them = app.chat_name(&id);
        let heading = Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD);
        self.print([Line::raw(""), rule(&them, self.width as usize, heading)]);
        let settled_msgs: Vec<&StoredMessage> = app.messages.iter().filter(|m| settled(m)).collect();
        let skip = settled_msgs.len().saturating_sub(HISTORY_SHOWN);
        if skip > 0 {
            self.print([Line::styled(tr!("  \u{2026} {skip} earlier messages not shown", skip), dim())]);
        }
        if app.messages.is_empty() {
            self.print([Line::styled(tr!("  No messages yet. Say hi!"), dim())]);
        }
        for (i, m) in settled_msgs.iter().enumerate() {
            self.printed.insert(m.id);
            if i >= skip {
                let lines = app.message_lines(m, &them, self.width as usize, &mut self.last_path, true);
                self.print(lines);
            }
        }
    }

    /// Things the classic screen shows in place that need a line here.
    fn on_event(&mut self, app: &mut App, ev: &Event) {
        match ev {
            Event::OnlineChanged { contact, online } if Some(*contact) == self.chat => {
                let name = app.contact_name(contact);
                let now = fmt_time(crate::util::now_ms());
                let (text, color) = if *online {
                    (tr!("  \u{25CF} {name} is online \u{00B7} {now}", name, now), Color::Green)
                } else {
                    (tr!("  \u{25CB} {name} went offline \u{00B7} {now}", name, now), Color::DarkGray)
                };
                self.print([Line::styled(text, Style::new().fg(color))]);
            }
            Event::Incoming { contact, .. } if Some(*contact) != app.selected && app.muted_until(contact).is_none() => {
                let name = app.chat_name(contact);
                app.info(if app.groups.iter().any(|g| &g.id == contact) {
                    tr!("New message in {name} \u{00B7} Ctrl+K to switch", name)
                } else {
                    tr!("New message from {name} \u{00B7} Ctrl+K to switch", name)
                });
            }
            _ => {}
        }
    }

    // ---- keys ----------------------------------------------------------------

    fn on_key(&mut self, app: &mut App, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if matches!(shortcut(&key), Some('c' | 'q')) {
            app.ending = Some(Ending::Quit);
            return;
        }
        if app.modal.is_some() {
            app.on_modal_key(key);
            return;
        }
        if self.switcher.is_some() {
            self.on_switcher_key(app, key);
            return;
        }
        if shortcut(&key) == Some('k') {
            let sel = app.selected.and_then(|s| app.chat_ids().iter().position(|c| *c == s)).unwrap_or(0);
            self.switcher = Some(Switcher { query: String::new(), sel });
            return;
        }
        let menu = self.menu(app);
        if !menu.is_empty() {
            let sel = self.menu_sel.min(menu.len() - 1);
            match key.code {
                KeyCode::Up => {
                    self.menu_sel = sel.checked_sub(1).unwrap_or(menu.len() - 1);
                    return;
                }
                KeyCode::Down => {
                    self.menu_sel = (sel + 1) % menu.len();
                    return;
                }
                KeyCode::Tab => {
                    self.complete(app, menu[sel].0);
                    return;
                }
                KeyCode::Enter if key.modifiers.is_empty() => {
                    let usage = menu[sel].0;
                    if takes_args(usage) {
                        self.complete(app, usage);
                    } else {
                        app.input = format!("/{}", command_name(usage)).chars().collect();
                        app.cursor = app.input.len();
                        self.menu_sel = 0;
                        app.submit();
                    }
                    return;
                }
                _ => {}
            }
        }
        match key.code {
            // The terminal scrolls by itself; chats switch with Ctrl+K.
            KeyCode::Up | KeyCode::Down | KeyCode::Tab | KeyCode::BackTab | KeyCode::PageUp | KeyCode::PageDown => {}
            _ => {
                let before = app.input.len();
                app.on_key(key);
                if app.input.len() != before {
                    self.menu_sel = 0;
                }
            }
        }
    }

    fn complete(&mut self, app: &mut App, usage: &str) {
        let space = if takes_args(usage) || usage.contains('[') { " " } else { "" };
        app.input = format!("/{}{space}", command_name(usage)).chars().collect();
        app.cursor = app.input.len();
        self.menu_sel = 0;
    }

    /// Commands matching what's typed after `/`, while it's just the name.
    fn menu(&self, app: &App) -> Vec<(&'static str, &'static str)> {
        if app.modal.is_some()
            || self.switcher.is_some()
            || app.input.first() != Some(&'/')
            || app.input.iter().any(|c| c.is_whitespace())
        {
            return Vec::new();
        }
        let typed: String = app.input[1..].iter().collect::<String>().to_lowercase();
        COMMANDS.iter().copied().filter(|(u, _)| command_name(u).starts_with(&typed)).collect()
    }

    /// Chats matching the switcher's search: (id, name), contacts then groups.
    fn switch_list(&self, app: &App) -> Vec<(LocalId, String)> {
        let q = self.switcher.as_ref().map(|s| s.query.to_lowercase()).unwrap_or_default();
        app.chat_ids()
            .into_iter()
            .map(|id| (id, app.chat_name(&id)))
            .filter(|(_, name)| name.to_lowercase().contains(&q))
            .collect()
    }

    fn on_switcher_key(&mut self, app: &mut App, key: KeyEvent) {
        let ctrl = ctrl_held(key.modifiers);
        let picked = {
            let list = self.switch_list(app);
            let Some(sw) = self.switcher.as_mut() else { return };
            let last = list.len().saturating_sub(1);
            match key.code {
                KeyCode::Esc => None,
                _ if shortcut(&key) == Some('k') => None,
                KeyCode::Enter => list.get(sw.sel.min(last)).map(|(id, _)| Some(*id)),
                KeyCode::Up => {
                    sw.sel = sw.sel.saturating_sub(1);
                    return;
                }
                KeyCode::Down | KeyCode::Tab => {
                    sw.sel = (sw.sel + 1).min(last);
                    return;
                }
                KeyCode::Backspace => {
                    sw.query.pop();
                    sw.sel = 0;
                    return;
                }
                KeyCode::Char(c) if !ctrl => {
                    sw.query.push(c);
                    sw.sel = 0;
                    return;
                }
                _ => return,
            }
        };
        self.switcher = None;
        if let Some(Some(id)) = picked {
            app.select(id);
        }
    }

    // ---- drawing -------------------------------------------------------------

    fn draw(&self, app: &App, f: &mut Frame) {
        app.caret.set(None);
        let area = f.area();
        let (panel_title, panel_style, panel) = self.panel(app, area.width);
        let panel_h = if panel.is_empty() { 0 } else { (panel.len() as u16 + 1).min(PANEL_ROWS) };
        let live = self.live_lines(app, area.width as usize);
        let [_, live_area, input_area, panel_area, status_area] = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(live.len() as u16),
            Constraint::Length(3),
            Constraint::Length(panel_h),
            Constraint::Length(1),
        ])
        .areas(area);

        f.render_widget(Paragraph::new(live), live_area);

        let blocked = app
            .selected_contact()
            .is_some_and(|c| matches!(c.state, ContactState::KeyChanged | ContactState::RemovedUs))
            || app.selected_group().is_some_and(|g| g.state != GroupState::Joined);
        // The box pulses when a message arrives in this chat.
        let border = match app.fx.progress(fx::Anim::Border) {
            _ if blocked => Style::new().fg(Color::Red),
            Some(p) if fx::blink(p * 1.5, 4.0) => Style::new().fg(Color::Magenta),
            _ => dim(),
        };
        let input_block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(self.chat_title(app))
            .border_style(border);
        let iw = input_block.inner(input_area);
        f.render_widget(input_block, input_area);
        f.render_widget(Paragraph::new(Span::styled("> ", Style::new().fg(Color::Cyan))), iw);
        let text_area = Rect { x: iw.x + 2, width: iw.width.saturating_sub(2), ..iw };
        let avail = text_area.width.saturating_sub(1) as usize;
        let (visible, cursor_x) = input_view(&app.input, app.cursor, avail, app.g.newline, term_widths());
        match app.input_hint() {
            Some(hint) if visible.is_empty() && self.switcher.is_none() => {
                let hint = tr!("{hint} \u{00B7} Ctrl+K chats", hint);
                f.render_widget(Paragraph::new(Span::styled(hint, dim())), text_area);
            }
            _ => f.render_widget(Paragraph::new(visible), text_area),
        }

        if !panel.is_empty() {
            let block = Block::default().borders(Borders::TOP).border_style(dim()).title(match &app.modal {
                Some(Modal::Verify { contact }) => app.verify_title(*contact, panel_title, panel_style),
                _ => Line::styled(panel_title, panel_style),
            });
            let inner = block.inner(panel_area);
            f.render_widget(block, panel_area);
            f.render_widget(Paragraph::new(panel), inner);
        }

        if let Some(sw) = &self.switcher {
            // The cursor goes to the switcher's search line.
            let x = panel_area.x + 3 + (sw.query.width() as u16).min(panel_area.width.saturating_sub(4));
            app.caret.set(Some(Position { x, y: panel_area.y + 1 }));
        } else if app.modal.is_none() {
            app.caret.set(Some(Position { x: text_area.x + cursor_x as u16, y: text_area.y }));
        }
        if let Some(at) = app.caret.get() {
            draw_caret(f, at);
        }

        self.draw_status(app, f, status_area);
        app.theme().apply(f.buffer_mut());
    }

    /// " ● Bob · ✓ verified · online, over Tor " for the input box's border.
    fn chat_title(&self, app: &App) -> Line<'static> {
        if let Some(g) = app.selected_group() {
            let (online, others) = app.engine.group_online(g);
            let mut spans = vec![
                Span::raw(" "),
                Span::styled("# ", Style::new().fg(Color::Cyan)),
                Span::styled(clean(&g.display_name()), Style::new().fg(Color::White).add_modifier(Modifier::BOLD)),
            ];
            let state = match g.state {
                GroupState::Joined => {
                    let n = g.members.len();
                    let mut t = format!(" \u{00B7} {n} {}", if n == 1 { "member" } else { "members" });
                    if others > 0 {
                        t.push_str(&tr!(" \u{00B7} {online} online", online));
                    }
                    t
                }
                GroupState::Joining => tr!(" \u{00B7} waiting to be added").into(),
                _ => tr!(" \u{00B7} not in it").into(),
            };
            spans.push(Span::styled(state, dim()));
            if let Some(s) = g.autodelete_secs {
                spans.push(Span::styled(tr!(" \u{00B7} disappearing {time}", time = describe_duration(s)), dim()));
            }
            if let Some(m) = app.mute_note(&g.id) {
                spans.push(Span::styled(format!(" \u{00B7} {m}"), dim()));
            }
            spans.push(Span::raw(" "));
            return Line::from(spans);
        }
        let Some(c) = app.selected_contact() else {
            return Line::styled(tr!(" no chat yet \u{00B7} /add <code> to add someone "), dim());
        };
        // Nobody checks on someone who removed us: what's known would be stale.
        let online = app.engine.is_online(&c.id) && c.state != ContactState::RemovedUs;
        let mut spans = vec![
            Span::raw(" "),
            if online {
                Span::styled("\u{25CF} ", Style::new().fg(Color::Green))
            } else {
                Span::styled("\u{25CB} ", dim())
            },
        ];
        let name = Span::styled(clean(&c.display_name()), Style::new().fg(Color::White).add_modifier(Modifier::BOLD));
        match app.fx.progress(fx::Anim::Online(c.id)) {
            Some(p) => spans.extend(fx::glint_spans(vec![name], p, fx::Tint::Green)),
            None => spans.push(name),
        }
        spans.push(Span::styled(" \u{00B7} ", dim()));
        let state = match (c.state, c.verified) {
            (ContactState::KeyChanged, _) => Span::styled(
                tr!("{warn} key changed", warn = app.g.warn),
                Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            (ContactState::RequestSent, _) => Span::styled(tr!("request sent"), Style::new().fg(Color::Yellow)),
            (ContactState::RemovedUs, _) => Span::styled(tr!("{cross} removed you", cross = app.g.cross), dim()),
            (_, true) => Span::styled(tr!("{tick} verified", tick = app.g.tick), Style::new().fg(Color::Green)),
            (_, false) => Span::styled(tr!("? not verified"), Style::new().fg(Color::Yellow)),
        };
        match app.fx.progress(fx::Anim::Verified(c.id)) {
            Some(p) => spans.extend(fx::glint_spans(vec![state], p, fx::Tint::Green)),
            None => spans.push(state),
        }
        let presence = if online {
            match app.engine.connection(&c.id) {
                Some(kind) => {
                    let p = Path::of(kind);
                    Some(Span::styled(tr!("online, {path}", path = p.described()), Style::new().fg(p.color())))
                }
                None => Some(Span::styled(tr!("online"), Style::new().fg(Color::Green))),
            }
        } else {
            match app.presence_since.get(&c.id) {
                Some((false, at)) => Some(Span::styled(tr!("offline since {time}", time = fmt_time(*at)), dim())),
                _ => None,
            }
        };
        if let Some(p) = presence {
            spans.push(Span::styled(" \u{00B7} ", dim()));
            spans.push(p);
        }
        if let Some(s) = c.autodelete_secs {
            spans.push(Span::styled(tr!(" \u{00B7} disappearing {time}", time = describe_duration(s)), dim()));
        }
        if let Some(m) = app.mute_note(&c.id) {
            spans.push(Span::styled(format!(" \u{00B7} {m}"), dim()));
        }
        spans.push(Span::raw(" "));
        Line::from(spans)
    }

    /// The panel under the input box: a dialog, the chat switcher, or the
    /// command menu. Empty when there's nothing to show.
    fn panel(&self, app: &App, width: u16) -> (String, Style, Vec<Line<'static>>) {
        let rows = (PANEL_ROWS - 1) as usize;
        let cyan = Style::new().fg(Color::Cyan);
        let highlight = Style::new().bg(Color::Indexed(237)).add_modifier(Modifier::BOLD);
        match &app.modal {
            Some(Modal::Requests { sel }) => {
                let lines: Vec<Line> = app.request_lines(*sel).into_iter().filter(not_blank).collect();
                // The keys stay visible; the list scrolls with the selection.
                let (keys, list) = lines.split_last().map(|(k, l)| (k.clone(), l.to_vec())).unwrap_or_default();
                let mut shown = window(list, rows - 1, *sel);
                shown.push(keys);
                return (format!(" {} ", app.requests_title()), cyan, shown);
            }
            Some(Modal::Members { group, sel }) => {
                let mut shown = window(app.member_rows(group, *sel), rows - 1, *sel);
                shown.push(Line::styled(app.member_keys(group, *sel), dim()));
                return (tr!(" {group} \u{00B7} members ", group = app.chat_name(group)), cyan, shown);
            }
            Some(Modal::PickMembers { group, sel, picked }) => {
                let mut shown = window(app.pick_rows(group, *sel, picked), rows - 1, *sel);
                shown.push(Line::styled(lookup(PICK_KEYS), dim()));
                return (tr!(" Invite to {group} ", group = app.chat_name(group)), cyan, shown);
            }
            Some(Modal::ConfirmLeave(id)) => {
                return (
                    tr!(" Leave group ").into(),
                    Style::new().fg(Color::Yellow),
                    vec![Line::raw(app.leave_question(id))],
                );
            }
            Some(Modal::Verify { contact }) => {
                let (color, lines) = app.verify_lines(*contact);
                let lines: Vec<Line> = lines.into_iter().filter(not_blank).collect();
                let name = app.contact_name(contact);
                return (tr!(" Verify {name} ", name), Style::new().fg(color), window(lines, rows, 0));
            }
            Some(Modal::ConfirmDelete(id)) => {
                let (title, question) = app.delete_question(id);
                return (format!(" {title} "), Style::new().fg(Color::Red), vec![Line::raw(question)]);
            }
            Some(Modal::Settings { sel }) => {
                let mut shown = window(app.settings_lines(*sel), rows - 1, *sel);
                shown.push(Line::styled(lookup(SETTINGS_KEYS), dim()));
                return (tr!(" Settings ").into(), cyan, shown);
            }
            Some(Modal::Choose { list, sel }) => {
                let mut shown = window(app.choose_lines(*list, *sel), rows - 1, *sel);
                shown.push(Line::styled(lookup(CHOOSE_KEYS), dim()));
                return (format!(" {} ", App::choose_title(*list)), cyan, shown);
            }
            Some(Modal::Links { sel }) => {
                let items: Vec<Line<'static>> =
                    app.link_rows(*sel, width as usize).into_iter().map(|(line, _)| line).collect();
                let mut shown = window(items, rows - 1, *sel);
                shown.push(Line::styled(lookup(LINK_KEYS), dim()));
                return (tr!(" Links in this chat \u{00B7} copy one ").into(), cyan, shown);
            }
            _ => {}
        }
        if let Some(sw) = &self.switcher {
            let list = self.switch_list(app);
            let sel = sw.sel.min(list.len().saturating_sub(1));
            let mut lines = vec![Line::from(vec![Span::styled(" > ", cyan), Span::raw(sw.query.clone())])];
            if list.is_empty() {
                lines.push(Line::styled(tr!("   no chat matches"), dim()));
            }
            let items: Vec<Line<'static>> = list
                .iter()
                .enumerate()
                .map(|(i, (id, name))| {
                    let contact = app.contacts.iter().find(|c| &c.id == id);
                    let group = app.groups.iter().find(|g| &g.id == id);
                    let online = match group {
                        Some(g) => app.engine.group_online(g).0 > 0,
                        None => app.engine.is_online(id) && contact.is_none_or(|c| c.state != ContactState::RemovedUs),
                    };
                    let dot = if online {
                        Span::styled("\u{25CF} ", Style::new().fg(Color::Green))
                    } else {
                        Span::styled("\u{25CB} ", dim())
                    };
                    let mut spans = vec![Span::raw("   "), dot, Span::raw(name.clone())];
                    let unread = contact.map(|c| c.unread).or(group.map(|g| g.unread)).unwrap_or(0);
                    if unread > 0 {
                        spans.push(Span::styled(tr!("  {unread} new", unread), Style::new().fg(Color::Yellow)));
                    }
                    if contact.is_some_and(|c| c.state == ContactState::RequestSent) {
                        spans.push(Span::styled(tr!("  request sent"), dim()));
                    }
                    if group.is_some_and(|g| g.state != GroupState::Joined) {
                        spans.push(Span::styled(tr!("  not in it"), dim()));
                    }
                    let line = Line::from(spans);
                    if i == sel { line.style(highlight) } else { line }
                })
                .collect();
            lines.extend(window(items, rows - 1, sel));
            return (tr!(" Switch chat \u{00B7} type to filter \u{00B7} Enter \u{00B7} Esc ").into(), cyan, lines);
        }
        let menu = self.menu(app);
        if menu.is_empty() {
            return (String::new(), Style::new(), Vec::new());
        }
        let sel = self.menu_sel.min(menu.len() - 1);
        let desc_w = (width as usize).saturating_sub(26);
        let items: Vec<Line<'static>> = menu
            .iter()
            .enumerate()
            .map(|(i, (usage, what))| {
                let what: String = about(what).chars().take(desc_w).collect();
                let line = Line::from(vec![
                    Span::styled(format!("  {usage:<22}"), Style::new().fg(Color::Cyan)),
                    Span::styled(what, dim()),
                ]);
                if i == sel { line.style(highlight) } else { line }
            })
            .collect();
        (tr!(" Commands \u{00B7} Tab completes \u{00B7} Enter runs ").into(), cyan, window(items, rows, sel))
    }

    /// Above the input box: why the chat is held up, and messages still on
    /// their way (they go into the scrollback once delivered).
    fn live_lines(&self, app: &App, width: usize) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        if let Some(g) = app.selected_group() {
            if let Some((text, style)) = app.group_banner(g) {
                let color = if style.bg.is_some() { Color::Yellow } else { style.fg.unwrap_or(Color::Yellow) };
                // Waiting to be added glimmers.
                let waiting = g.state == GroupState::Joining;
                for row in wrap(&text, width.saturating_sub(2).max(10)).into_iter().take(2) {
                    let style = Style::new().fg(color);
                    lines.push(if waiting {
                        app.glimmer(format!(" {row}"), style, fx::Tint::soft(style))
                    } else {
                        Line::styled(format!(" {row}"), style)
                    });
                }
            }
            let them = app.chat_name(&g.id);
            let mut path = self.last_path;
            let pending: Vec<Line<'static>> = app
                .messages
                .iter()
                .filter(|m| !settled(m))
                .flat_map(|m| app.message_lines(m, &them, width, &mut path, false))
                .collect();
            let room = LIVE_ROWS.saturating_sub(lines.len());
            let skip = pending.len().saturating_sub(room);
            lines.extend(pending.into_iter().skip(skip));
            lines.extend(app.activity_line());
            return lines;
        }
        let Some(c) = app.selected_contact() else { return lines };
        let banner = match c.state {
            ContactState::KeyChanged => Some((
                tr!(
                    "{warn} {name}'s key changed. Sending is blocked until you verify again: /verify while you're both online.",
                    warn = app.g.warn,
                    name = clean(&c.display_name())
                ),
                Color::Red,
                false,
            )),
            ContactState::RequestSent => {
                let (status, waiting) = app.engine.request_progress(c);
                Some((clean(&status), Color::Yellow, waiting))
            }
            ContactState::RemovedUs => Some((
                tr!(
                    "{name} removed you as a contact. The chat stays here, but nothing can be sent. To ask them again, type /add.",
                    name = clean(&c.display_name())
                ),
                Color::Gray,
                false,
            )),
            _ => app.engine.reachability_hint(c).map(|h| (clean(&h), Color::Yellow, false)),
        };
        if let Some((text, color, waiting)) = banner {
            for row in wrap(&text, width.saturating_sub(2).max(10)).into_iter().take(2) {
                let style = Style::new().fg(color);
                lines.push(if waiting {
                    app.glimmer(format!(" {row}"), style, fx::Tint::soft(style))
                } else {
                    Line::styled(format!(" {row}"), style)
                });
            }
        }
        let them = clean(&c.display_name());
        let mut path = self.last_path;
        let pending: Vec<Line<'static>> = app
            .messages
            .iter()
            .filter(|m| !settled(m))
            .flat_map(|m| app.message_lines(m, &them, width, &mut path, false))
            .collect();
        let room = LIVE_ROWS.saturating_sub(lines.len());
        let skip = pending.len().saturating_sub(room);
        lines.extend(pending.into_iter().skip(skip));
        lines.extend(app.activity_line());
        lines
    }

    fn draw_status(&self, app: &App, f: &mut Frame, area: Rect) {
        let right = app.network_line();
        let rw = (right.width() as u16).min(area.width / 2);
        let [l, r] = Layout::horizontal([Constraint::Min(1), Constraint::Length(rw)]).areas(area);
        let left = match app.notice_line() {
            Some(line) => line,
            None if app.request_count() > 0 => Line::styled(
                format!(
                    " {} \u{00B7} /requests",
                    match (app.requests.is_empty(), app.request_count()) {
                        (true, n) => tr_n!(n, "{n} group invitation", "{n} group invitations"),
                        (false, n) if app.invites.is_empty() => {
                            tr_n!(n, "{n} contact request", "{n} contact requests")
                        }
                        (false, n) => tr_n!(n, "{n} request", "{n} requests"),
                    }
                ),
                Style::new().fg(Color::Yellow),
            ),
            _ if app.newer_exe => {
                Line::styled(tr!(" A new smail is ready \u{00B7} /restart"), Style::new().fg(Color::Yellow))
            }
            _ => Line::styled(tr!(" Ctrl+K chats \u{00B7} / commands \u{00B7} Ctrl+C quit"), dim()),
        };
        f.render_widget(Paragraph::new(left), l);
        f.render_widget(Paragraph::new(right), r);
    }
}

/// The inline screen, until it ends (`app.ending`).
pub(super) async fn run(app: &mut App, ui_rx: &mut mpsc::UnboundedReceiver<UiMsg>) -> Result<()> {
    // Measure the terminal on the current line (the samples are erased), then
    // take over only the bottom rows.
    crossterm::terminal::enable_raw_mode()?;
    TERM_WIDTHS.store(probe_terminal().bits(), Ordering::Relaxed);
    let mut terminal = Terminal::with_options(
        ratatui::backend::CrosstermBackend::new(std::io::stdout()),
        TerminalOptions { viewport: Viewport::Inline(AREA_ROWS) },
    )?;
    let engine = app.engine.clone();
    let name = clean(&engine.display_name());
    app.base_title = if name.is_empty() { "smail".to_string() } else { format!("smail — {name}") };
    let _ = execute!(std::io::stdout(), EnableBracketedPaste, crossterm::event::EnableFocusChange);
    app.update_title();
    let mut ui = Inline::new(terminal.size()?.width);
    ui.print_banner(app);
    let mut term_events = EventStream::new();
    let mut engine_events = engine.subscribe();
    let mut tick = tokio::time::interval(Duration::from_millis(500));

    let result: Result<()> = async {
        loop {
            ui.width = terminal.size()?.width;
            ui.sync(app);
            ui.flush(&mut terminal, app.theme())?;
            draw_frame(&mut terminal, |f| ui.draw(app, f), || app.caret.get())?;
            let moving = app.animating();
            tokio::select! {
                ev = term_events.next() => match ev {
                    Some(Ok(TermEvent::Key(k))) => ui.on_key(app, k),
                    Some(Ok(TermEvent::FocusGained)) => app.set_focus(true),
                    Some(Ok(TermEvent::FocusLost)) => app.set_focus(false),
                    Some(Ok(TermEvent::Paste(s))) => {
                        if app.modal.is_none() && ui.switcher.is_none() {
                            app.insert_pasted(&s);
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Err(e.into()),
                    None => break,
                },
                ev = engine_events.recv() => match ev {
                    Ok(e) => {
                        app.on_engine_event(e.clone());
                        ui.on_event(app, &e);
                    }
                    Err(RecvError::Lagged(_)) => app.refresh_all(),
                    Err(RecvError::Closed) => break,
                },
                Some(m) = ui_rx.recv() => app.on_ui_msg(m),
                _ = tick.tick() => app.check_network(),
                _ = tokio::time::sleep(fx::FRAME), if moving => app.check_network(),
            }
            if app.ending.is_some() {
                break;
            }
        }
        // Whatever was still waiting to be printed, then leave the scrollback
        // as it is: only the input area goes away.
        ui.sync(app);
        ui.flush(&mut terminal, app.theme())?;
        terminal.clear()?;
        Ok(())
    }
    .await;

    let _ = execute!(std::io::stdout(), DisableBracketedPaste, crossterm::event::DisableFocusChange);
    ratatui::restore();
    let _ = execute!(std::io::stdout(), crossterm::cursor::Show);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use ratatui::backend::TestBackend;

    use crate::engine::EngineConfig;
    use crate::identity::Identity;
    use crate::keystore::MasterKey;
    use crate::store::Store;
    use crate::transport::memory::MemoryNet;
    use crate::transport::{Router, Transport};
    use crate::util::random_bytes;

    /// An app with contacts called `names`; the first one's chat holds `texts`
    /// (incoming, settled) and one queued outgoing message.
    fn app(names: &[&str], texts: &[&str]) -> (App, Engine) {
        let net = MemoryNet::new();
        let id = Arc::new(Identity::generate());
        let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
        let mut first = None;
        for (i, n) in names.iter().enumerate() {
            let mut c = Contact::new(random_bytes(), Identity::generate().public(), ContactState::Active, i as u64);
            c.their_name = n.to_string();
            store.put_contact(&c).unwrap();
            first.get_or_insert(c.id);
        }
        if let Some(cid) = first {
            for (i, t) in texts.iter().chain(&["still queued"]).enumerate() {
                let queued = i == texts.len();
                store
                    .insert_message(&StoredMessage {
                        id: random_bytes(),
                        wire_id: random_bytes(),
                        contact: cid,
                        outgoing: queued,
                        sent_ms: i as u64 + 1,
                        local_ms: i as u64 + 1,
                        text: t.to_string(),
                        status: if queued { MsgStatus::Queued } else { MsgStatus::Received },
                        file: None,
                        via: (!queued).then(|| TOR_KIND.to_string()),
                        group: None,
                    })
                    .unwrap();
            }
        }
        let (tx, rx) = mpsc::channel(8);
        let t = net.transport(tx);
        let router = Arc::new(Router::new(id.clone(), vec![t as Arc<dyn Transport>], None));
        let engine = Engine::start(id, store, router, rx, EngineConfig::fast());
        let (ui_tx, _ui_rx) = mpsc::unbounded_channel();
        let mut app = App::new(engine.clone(), ui_tx, false, UiSettings::default());
        if let Some(c) = app.contacts.iter().find(|c| c.their_name == names[0]).map(|c| c.id) {
            app.select(c);
        }
        (app, engine)
    }

    fn screen(ui: &Inline, app: &App) -> String {
        let mut term = Terminal::new(TestBackend::new(100, AREA_ROWS)).unwrap();
        term.draw(|f| ui.draw(app, f)).unwrap();
        term.backend().buffer().content().iter().map(|c| c.symbol()).collect()
    }

    fn printed(ui: &mut Inline) -> String {
        let lines = std::mem::take(&mut ui.out);
        lines.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>() + "\n").collect()
    }

    fn press(ui: &mut Inline, app: &mut App, code: KeyCode, mods: KeyModifiers) {
        ui.on_key(app, KeyEvent::new(code, mods));
    }

    fn type_str(ui: &mut Inline, app: &mut App, s: &str) {
        for c in s.chars() {
            press(ui, app, KeyCode::Char(c), KeyModifiers::NONE);
        }
    }

    #[tokio::test]
    async fn history_goes_to_the_scrollback_once_and_queued_messages_wait() {
        let (mut app, engine) = app(&["Bob"], &["hi there", "how are you"]);
        let mut ui = Inline::new(100);
        ui.sync(&mut app);
        let out = printed(&mut ui);
        assert!(out.contains("Bob") && out.contains("hi there") && out.contains("how are you"), "{out}");
        assert!(!out.contains("still queued"), "queued messages stay above the input box");
        // Nothing new: nothing printed again.
        ui.sync(&mut app);
        assert!(printed(&mut ui).is_empty());
        // The queued one shows in the live area, with a line saying why it waits.
        let s = screen(&ui, &app);
        assert!(s.contains("still queued") && s.contains("(queued)"), "{s}");
        assert!(s.contains("Bob is offline"), "{s}");
        // Effects don't change it: no breathing dot.
        app.fx = fx::Fx::new(true);
        let s = screen(&ui, &app);
        assert!(s.contains("(queued)"), "{s}");
        assert!(!s.contains('\u{25CF}'), "{s}");
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn waiting_lines_glimmer_and_names_sweep_in_the_title() {
        let (mut app, engine) = app(&["Bob"], &[]);
        let ui = Inline::new(100);
        app.fx = fx::Fx::new(true);
        app.fx.rewind(Duration::from_millis(400));
        let id = app.contacts[0].id;
        // The cursor waits after the prompt: a block drawn there.
        let mut term = Terminal::new(TestBackend::new(100, AREA_ROWS)).unwrap();
        term.draw(|f| ui.draw(&app, f)).unwrap();
        let at = app.caret.get().expect("a cursor");
        let buf = term.backend().buffer();
        assert_eq!(buf[(at.x - 2, at.y)].symbol(), ">");
        let reversed: Vec<_> = buf
            .content()
            .iter()
            .enumerate()
            .filter(|(_, c)| c.modifier.contains(Modifier::REVERSED))
            .map(|(i, _)| buf.pos_of(i))
            .collect();
        assert_eq!(reversed, vec![(at.x, at.y)]);
        // A request waiting for an answer glimmers in yellow.
        app.contacts[0].state = ContactState::RequestSent;
        let lines = ui.live_lines(&app, 100);
        let first = lines.first().expect("the request line");
        assert!(first.spans.len() > 1, "{first:?}");
        // Golden, not white: it stays yellow.
        assert!(first.spans.iter().any(|s| s.style.fg == Some(Color::Indexed(178))), "{first:?}");
        assert!(first.spans.iter().all(|s| s.style.fg != Some(Color::White)), "{first:?}");
        app.contacts[0].state = ContactState::Active;
        // Coming online: Bob's name in the title sweeps once.
        let green = |app: &App| {
            ui.chat_title(app)
                .spans
                .iter()
                .any(|s| s.content.contains('B') && matches!(s.style.fg, Some(Color::Green | Color::LightGreen)))
        };
        assert!(!green(&app));
        app.fx.start_ago(fx::Anim::Online(id), Duration::from_millis(500));
        assert!(green(&app), "{:?}", ui.chat_title(&app));
        // /verify: its title in the panel lights up softly as well.
        app.modal = Some(Modal::Verify { contact: id });
        let mut term = Terminal::new(TestBackend::new(100, AREA_ROWS)).unwrap();
        term.draw(|f| ui.draw(&app, f)).unwrap();
        let buf = term.backend().buffer();
        let (x, y) = (0..AREA_ROWS)
            .find_map(|y| {
                let row: String = (0..100).map(|x| buf[(x, y)].symbol()).collect();
                row.find("Verify Bob").map(|i| (row[..i].chars().count() as u16, y))
            })
            .expect("the verify title");
        let mut colors: Vec<_> = (x..x + 10).map(|x| buf[(x, y)].fg).collect();
        colors.dedup();
        assert!(colors.len() > 1 && !colors.contains(&Color::White), "{colors:?}");
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn settings_open_in_the_panel_and_the_theme_colours_it() {
        let (mut app, engine) = app(&["Bob"], &[]);
        let ui = Inline::new(100);
        app.settings.ui = UiMode::Inline;
        app.command("settings");
        let s = screen(&ui, &app);
        assert!(s.contains("Settings") && s.contains("Theme") && s.contains("Classic"), "{s}");
        assert!(!s.contains("Mouse"), "the terminal keeps the mouse here: {s}");
        // A theme colours the panel too, and what's printed into the scrollback.
        app.settings.theme = ThemeName::Ocean;
        let mut term = Terminal::new(TestBackend::new(100, AREA_ROWS)).unwrap();
        term.draw(|f| ui.draw(&app, f)).unwrap();
        assert!(term.backend().buffer().content.iter().all(|c| c.fg != Color::Cyan && c.fg != Color::Reset));
        // /theme and /language on their own: a list in the panel.
        app.command("theme");
        let s = screen(&ui, &app);
        assert!(s.contains("Theme") && s.contains("blues and teals") && s.contains("[Enter] pick"), "{s}");
        app.modal = None;
        app.command("language");
        let s = screen(&ui, &app);
        assert!(s.contains("Language") && s.contains("Eesti") && s.contains("Suomi"), "{s}");
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn ctrl_o_copies_a_link_from_the_panel() {
        let (mut app, engine) = app(&["Bob"], &["look: https://example.net/a?b=1."]);
        let copied: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let log = copied.clone();
        app.copy = Box::new(move |s| {
            log.lock().unwrap().push(s.to_string());
            Ok(())
        });
        let mut ui = Inline::new(100);
        ui.sync(&mut app);
        let out = printed(&mut ui);
        assert!(out.contains("https://example.net/a?b=1."), "{out}");
        press(&mut ui, &mut app, KeyCode::Char('o'), KeyModifiers::CONTROL);
        let s = screen(&ui, &app);
        assert!(s.contains("Links in this chat") && s.contains("example.net"), "{s}");
        press(&mut ui, &mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(*copied.lock().unwrap(), vec!["https://example.net/a?b=1"]);
        assert!(app.modal.is_none());
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn ctrl_v_pastes_and_altgr_types_here_too() {
        let (mut app, engine) = app(&["Bob"], &[]);
        app.paste = Box::new(|| Ok("hello\r\nthere".into()));
        let mut ui = Inline::new(100);
        ui.sync(&mut app);
        let altgr = KeyModifiers::CONTROL | KeyModifiers::ALT;
        press(&mut ui, &mut app, KeyCode::Char('v'), KeyModifiers::CONTROL);
        press(&mut ui, &mut app, KeyCode::Char('@'), altgr);
        assert_eq!(app.input.iter().collect::<String>(), "hello\nthere@");
        // AltGr+Q (@ on German keyboards) types; it doesn't quit.
        press(&mut ui, &mut app, KeyCode::Char('q'), altgr);
        assert!(app.ending.is_none());
        // In the chat switcher (Ctrl+K), AltGr characters go into the search.
        press(&mut ui, &mut app, KeyCode::Char('k'), KeyModifiers::CONTROL);
        press(&mut ui, &mut app, KeyCode::Char('@'), altgr);
        assert_eq!(ui.switcher.as_ref().map(|s| s.query.as_str()), Some("@"));
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn slash_opens_a_command_menu_that_completes() {
        let (mut app, engine) = app(&["Bob"], &[]);
        let mut ui = Inline::new(100);
        ui.sync(&mut app);
        type_str(&mut ui, &mut app, "/se");
        let s = screen(&ui, &app);
        assert!(s.contains("/send <path>") && !s.contains("/save"), "{s}");
        press(&mut ui, &mut app, KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(app.input.iter().collect::<String>(), "/send ");
        // Enter on a command without arguments runs it.
        app.input.clear();
        app.cursor = 0;
        type_str(&mut ui, &mut app, "/he");
        press(&mut ui, &mut app, KeyCode::Enter, KeyModifiers::NONE);
        ui.sync(&mut app);
        let out = printed(&mut ui);
        assert!(out.contains("/verify") && out.contains("Ctrl+K"), "help goes to the scrollback: {out}");
        assert!(app.modal.is_none());
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn ctrl_k_switches_chats_and_prints_the_new_one() {
        let (mut app, engine) = app(&["Alice", "Bob"], &["from alice"]);
        let mut ui = Inline::new(100);
        ui.sync(&mut app);
        printed(&mut ui);
        press(&mut ui, &mut app, KeyCode::Char('k'), KeyModifiers::CONTROL);
        type_str(&mut ui, &mut app, "bo");
        let s = screen(&ui, &app);
        assert!(s.contains("Switch chat") && s.contains("Bob") && !s.contains("Alice  "), "{s}");
        press(&mut ui, &mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(app.selected_contact().map(|c| c.their_name.clone()).as_deref(), Some("Bob"));
        ui.sync(&mut app);
        let out = printed(&mut ui);
        assert!(out.contains("Bob") && out.contains("No messages yet"), "{out}");
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn tor_messages_are_marked_in_the_scrollback() {
        let (mut app, engine) = app(&["Bob"], &["over the onion"]);
        let mut ui = Inline::new(100);
        ui.sync(&mut app);
        let out = printed(&mut ui);
        // Emoji assumed to work in tests (nothing measured): the onion marks it.
        assert!(out.contains("\u{1F9C5}") && out.contains("over the onion"), "{out}");
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn groups_print_their_senders_and_switch_with_ctrl_k() {
        let (mut app, fx) = group_fixture(UiSettings::default());
        let mut ui = Inline::new(100);
        ui.sync(&mut app);
        let out = printed(&mut ui);
        assert!(out.contains("# Trip") && out.contains("Bob:") && out.contains("~Dave:"), "{out}");
        assert!(out.contains("You added ~Dave."), "{out}");
        let s = screen(&ui, &app);
        assert!(s.contains("3 members") && s.contains("on my way"), "{s}");
        press(&mut ui, &mut app, KeyCode::Char('k'), KeyModifiers::CONTROL);
        let s = screen(&ui, &app);
        assert!(s.contains("# Trip") && s.contains("Carol"), "{s}");
        type_str(&mut ui, &mut app, "car");
        press(&mut ui, &mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(app.selected_contact().map(|c| c.their_name.as_str()), Some("Carol"));
        app.command("requests");
        let s = screen(&ui, &app);
        assert!(s.contains("Group invitations") && s.contains("Party"), "{s}");
        fx.engine.shutdown().await;
    }
}
