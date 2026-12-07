# smail guide

Everything smail can do. New to smail? Start with the quick start in
[README.md](README.md). Inside smail, `/help` lists every command and key.

## Commands

| Command | |
|---|---|
| `/code` | show your contact code and QR |
| `/add <code>` | send a contact request (on its own, in the chat of someone who removed you: ask them again) |
| `/requests` | review contact requests and group invitations (`a` accept, `i` ignore) |
| `/verify` | live safety-word check with the selected contact |
| `/group <name>` · `/invite` | start a group chat · invite contacts to it (its creator) |
| `/members` · `/leave` | who's in the group (remove people, ask them to be a contact) · leave it |
| `/send <path>` · `/save` | send a file · save the newest received file to Downloads |
| `/rename <name>` · `/name <name>` | local name for a contact (in a group: the group's name) · your own display name |
| `/autodelete off\|1h\|1d\|7d\|30d` | disappearing messages in this chat (in a group: your copy) |
| `/clear` | clear the chat's history **and cancel messages that haven't been sent yet** |
| `/delete` | remove the contact, who is told (history, unsent messages and session included); in a group: leave it and delete the chat |
| `/replacekey <code>` | a contact got a new key (they must be re-verified) |
| `/tor off\|on\|only` | network mode: smail starts again by itself to switch (a passphrase profile asks you to type `/restart`) |
| `/bridge add <line>` · `/bridge clear` | Tor bridges, so your network can't see you use Tor (`/restart` applies them) |
| `/restart` | start smail again in the same window, on the same chat: for a new smail.exe (the status bar says when one is there) |
| `/mute [1h\|8h\|1d\|1w]` · `/unmute` | no alerts from this chat (on its own: until you unmute); messages still arrive and count |
| `/quiet 22:00-07:00` · `/quiet off` | quiet hours: no alerts at all in those hours |
| `/settings` | all the settings below in one dialog: arrows choose and change, at once |
| `/language [code]` | language: on its own, a list to pick from; or `en` (default), `et` Estonian, `fi` Finnish, `pl` Polish, `de` German (drafts) |
| `/theme [name]` | colours: on its own, a list that shows each theme as you move to it (Enter keeps it, Esc puts yours back); or classic, calm, contrast, light, mono, ocean, ember, pink (see below) |
| `/notify off\|flash\|on\|preview` | new-message alerts (see below) |
| `/startup on\|off` | start smail minimised when you log in |
| `/ui classic\|inline` | chat screen style, switched at once (see below) |
| `/effects on\|off` | animations: shimmer, fades, flashes (see below) |
| `/mouse on\|off` | clicking in the classic screen (off by default, so the terminal's own select, copy and paste work) |
| `/retry` · `/quit` | retry delivery now · exit (Ctrl+C) |

Keys: `↑`/`↓`/`Tab` switch contact, `PgUp`/`PgDn` scroll, `Alt+Enter` new line,
`Ctrl+O` copy a link from the chat.

## Removing a contact

`/delete` tells them: their smail says you removed them, keeps the chat, and stops
sending to you. Being contacts again takes a new request that the other one
accepts, so nobody is back without saying yes. The same goes for a contact who
asks again (say, after losing their profile): the request waits in `/requests`.

## Formatting, links and the mouse

* **Formatting** in messages: `**bold**`, `*italic*`, `` `code` ``, code blocks
  between ` ``` ` lines, `> quotes` and `- lists`. It only changes how messages look:
  what's sent is exactly what you typed.
  Markers that don't pair up stay as typed (`2*3*4`, `snake_case`).
* **Links** (`https://…`, `www.…`) are underlined. smail **never opens a link**,
  it only copies it, so you decide where to paste it (Tor Browser keeps your IP
  hidden; a normal browser doesn't). When you copy one, the status bar says where it
  really leads, and warns when the address uses look-alike letters from another
  alphabet (`раypal.com` instead of `paypal.com`). Markdown-style links
  (`[text](address)`) are shown as typed, so a label can't hide the address.
  (Windows Terminal may still make plain addresses Ctrl+clickable by itself.)
* **Mouse**: by default smail leaves the mouse to the terminal, so you select,
  copy and paste as usual (in the classic Windows console: drag to select, Enter or
  right-click copies, right-click pastes). `/mouse on` lets the classic
  screen use it instead: click a contact to open the chat, a link to copy it, a
  received file to save it; right-click copies a message and pastes anywhere else;
  the wheel scrolls. Commands in `/help`, the hints under the contact list and the
  keys in dialogs can be clicked too, and clicking your code in `/code` copies it.
  While smail has the mouse, the console can't select with it. `Ctrl+O` copies a
  link either way.
* **Pasting**: `Ctrl+V` and `Shift+Insert` paste into the typing box on both screens,
  with the mouse on or off. smail reads the clipboard itself, because the classic
  Windows console doesn't paste on Ctrl+V for a full-screen program. Line breaks are
  kept, and text longer than a message (64 KB) is cut off with a note.
* **AltGr** works for typing: `@`, `€`, `{`… on Estonian, German or Polish keyboards.
* **Typing cursor**: a block drawn by smail in the typing box. The console's own
  blinking cursor stays hidden while smail runs, because it flickers next to
  moving effects.
* **Effects**: work in progress and waiting shimmer ("Sending to Bob…", a file on
  its way, "Tor starting 45%", "Waiting for Bob to accept…", "Connecting to Bob…" in
  /verify, softly, with a calm light over the dialog's title; yellow ones stay
  yellow, with a golden band); a name sweeps once when someone comes online or is verified; new messages
  fade in, ticks flash when delivered, notices fade out. Only colours change, so they work in the classic Windows
  console too. `/effects off` (or `--effects off`, or `NO_COLOR`) turns them off.

## Themes and settings

`/settings` lists the settings (language, theme, effects, mouse, alerts, quiet hours,
screen, start at login, Tor); `↑`/`↓` choose, `←`/`→` or Enter change, and each change
applies at once and is saved (for Tor, smail starts again by itself).

Themes change only colours, everywhere at once (try them in `/settings`):

| Theme | |
|---|---|
| `classic` (default) | the console's own colours |
| `calm` | soft, muted colours |
| `contrast` | bright colours, hints in white |
| `light` | dark text on white; smail paints its own background (the inline screen only its own rows, so a light console suits it there) |
| `mono` | no colours, only bold and reversed; nothing moves. `NO_COLOR` means mono |
| `ocean` · `ember` · `pink` | blues and teals · warm oranges · pinks with mint and peach |

`--theme <name>` picks one for a single run.

## Languages

English by default; also Estonian (`et`), Finnish (`fi`), Polish (`pl`) and German
(`de`). `/language` (a list), the Language row in `/settings`,
`language = "et"` in config.toml, or `--lang et` for one run switch at once.
The translations are drafts until native speakers have read them. Commands stay `/add`,
`/verify`… in every language, so friends can tell each other what to type, and the
safety words in `/verify` stay English: both of you must see the same words. Group
notices ("Bob joined.") follow your language, even old ones. A text that hasn't been
translated yet shows in English. In dialogs, the letter keys work with a Russian
keyboard layout too.

## Group chats

* **`/group Trip`** starts a group called Trip and opens a list of your contacts:
  pick people with Space (or a click) and press Enter to invite them. The group
  shows in the contact list as `# Trip`.
* **Invitations** appear in `/requests` next to contact requests. Only your contacts
  can invite you, and nothing happens until you say yes.
* **Members don't need to be each other's contacts.** smail has no server to relay
  through, so members connect to each other directly. **That means they learn each
  other's connection address**: your IP address normally, only your onion address
  with `/tor only`. The invitation says so before you join. Someone in a group who
  isn't your contact is shown as `~Dave`, so a stranger can't pass as your contact
  Dave; they can't send you one-to-one messages, and if they ask to be your contact
  it's an ordinary request you accept or ignore.
* **The creator manages the group:** only they add and remove people (`/invite`,
  `/members` then `x`) and rename it. Anyone can `/leave`; when the creator
  leaves, the next member takes over. Changes show in the chat ("Alice added
  ~Dave"), so nobody can be slipped in unseen.
* **Messages** show who wrote them, a colour per person. Your messages show `√` once
  every member has them and `√ 2/3` while some are still waiting: members who are
  offline get them when they're back, as in one-to-one chats. If you leave before a
  message reached everyone, it keeps showing `√ 1/2` (or "not sent").
* **Files** work too (`/send`), up to 25 MB, because every member gets their own copy.
* **Limits:** up to 16 people. Verification stays one to one: verify the members
  who are your contacts in their own chats.

How it works: each message is encrypted and sent to every member separately, over
the same sessions as one-to-one chats, so a group message is exactly as safe as a
direct one. There's no shared group key to steal. Like in every messenger built this
way (Signal's included), a sender could send different members different texts.
[DESIGN.md](DESIGN.md) has the details.

## The status bar, files and restarting

* **Network dots** at the bottom right: `● direct  ● Tor  ● onion`. A dot pulses
  (`· • ● •`) while its part gets ready (`• Tor 45%`), a hollow `○` waits for
  another part, and when a part is ready its `○` fills in. A red `!` means
  trouble (`! Tor blocked`), and the reason shows on the left. With effects off,
  nothing moves.
* **Files**: `/send` prepares a file in the background, so the screen carries on.
  If either of
  you gives up on a file halfway (`/clear`, deleting the chat, disappearing
  messages), the other side's copy says "cancelled" instead of "receiving" for
  ever, and nothing else waits behind it.
* **`/restart`** starts smail again in the same window, on the same chat: handy
  after updating smail.exe (the status bar says "A new smail is ready"). It
  keeps the Tor mode it runs in.

## Two chat screens

* **classic** (default): full screen, your contacts on the left and the chat on
  the right.
* **inline** (`smail --ui inline`, or `/ui inline`): messages are printed into
  the terminal's own scrollback, so the mouse wheel, selecting and copying work
  like everywhere else. Only a small area
  at the bottom is smail's: messages still on their way, a rounded input box
  whose border shows who you're talking to and how ("● Bob · ✓ verified ·
  online, over Tor"), and a status line. Type `/` and a menu of commands opens
  and narrows as you type (`Tab` completes, `Enter` runs). `Ctrl+K` opens a chat
  switcher (type part of a name, `Enter`). One chat is shown at a time;
  switching prints its recent history. Contact requests, verification and
  deleting show their questions under the input box; `/help` and `/code` print
  into the scrollback.

Both screens are the same program with the same commands and data; switch any
time. In the inline screen, resizing the window can leave a few stray lines in
the scrollback: what's printed there belongs to the terminal, and smail can't
redraw it.

## Tor modes

| Mode | Who can reach you | Your IP address is seen by |
|---|---|---|
| `off` (default) | direct contacts | contacts you talk to, iroh relays, the pkarr lookup server |
| `on` | direct and private-mode contacts | same as `off` |
| `only` (private mode) | contacts with Tor `on` or `only` | nobody (Tor hides it) |

Which settings can reach each other:

| You \ them | `off` | `on` | `only` |
|---|---|---|---|
| `off` | yes, direct | yes, direct | **no** (they're only on Tor) |
| `on` | yes, direct | yes, direct | yes, over Tor |
| `only` | **no** (they're not on Tor) | yes, over Tor | yes, over Tor |

smail says so in the chat when a contact can't be reached with your current
mode, and while a contact request is waiting, the yellow banner says whether it
got through and, if not, why (Tor still starting, not found on Tor, offline) and
when the next try is. `/retry` tries again right away. The first Tor start
downloads the Tor directory (a few MB) and can take a minute. Tor adds roughly
30–60 MB of memory.

Adding someone over Tor takes a minute or two: Tor has to find each person's
onion service once in each direction (their name and online dot appear when
their acceptance arrives). After that, smail keeps the connection open while
you're chatting, so messages take seconds. With Tor `on`, contacts you can reach
directly never wait for Tor. A Tor contact who is offline is checked at most
every 30 minutes, because each check costs Tor lookups; they reach you as soon
as they come online, and anything queued for them goes out right then.

**Seeing what went over Tor.** In the chat, each message has a thin bar in front
of it: purple if it went over Tor, grey if it went directly (in terminals that
can draw emoji, Tor messages get an onion, 🧅, instead). Where the connection
changes, a line says "now over Tor" or "now direct", and the chat title shows
how you're connected right now ("online, over Tor"). The status bar briefly
shows "● Bob is online" or "○ Bob went offline" when a contact's state changes,
and the chat title shows "offline since 14:05".

## Tor bridges

Tor relays are publicly listed, so your network (an ISP, a school, an employer)
can see that you use Tor, though not who you talk to. **Bridges** are unlisted
entry relays that hide this, and they also get around networks that block Tor.

1. Get bridge lines from <https://bridges.torproject.org> (or the Tor Project's
   Telegram bot `@GetBridgesBot`).
2. In smail: `/bridge add <line>` for each line, then restart. The status bar
   shows "Tor ready via bridge".

Plain bridges (lines that start with an address) work as they are, but Tor's
traffic can still be recognised by its pattern. Disguised bridges (`obfs4`,
`webtunnel`) hide that too, but need the Tor Project's helper program
**lyrebird** next to smail: `/bridge helper C:\path\to\lyrebird.exe`. You can
use bridges alone; your contacts don't need them.

If Tor stays stuck while starting, the status bar says why (for example
"something blocks Tor") and smail explains the two usual causes: security
software that scans encrypted connections (exclude `smail.exe` from it), or a
network that blocks Tor (use obfs4 bridges).

## Alerts and starting at login

`/notify` chooses what happens when a message or contact request arrives while
smail isn't the window in front:

| Mode | What you get |
|---|---|
| `off` | nothing |
| `flash` (default) | the taskbar button flashes (orange on Windows) until you open smail, and the window title shows the unread count, e.g. `(3) smail` |
| `on` | as `flash`, plus a system notification "New message from Bob" |
| `preview` | as `flash`, plus a notification with the message text |

On Windows, turning notifications on adds an "smail" entry to the Start menu:
Windows only shows notifications for apps it knows. On Linux, notifications use
`notify-send` and the flash is the terminal bell (most terminals then mark the
window as urgent).

`/startup on` starts smail when you log in, with its window minimised (Windows:
a shortcut in your Startup folder; Linux: an autostart entry that opens your
terminal). `/startup off` removes it, and so does `smail wipe`.

## Command line

```text
smail code [--qr]          print your contact code
smail add <code>           send a contact request from a script
smail export <file>        passphrase-protected backup of your identity
smail import <file>        restore it on a new machine (empty data folder)
smail where                print the data folder
smail wipe                 permanently delete your identity and all data
  --data-dir <dir>         use another profile (run two on one machine)
  --passphrase             protect a new identity with a passphrase instead of the OS key store
  --relay <url>            use your own iroh relay
  --tor off|on|only        network mode for this run
  --minimized              start with the window minimised
```

## Your data

| | Windows | Linux |
|---|---|---|
| Data folder | `%APPDATA%\smail-data` | `~/.local/share/smail-data` |
| Master key | Credential Manager | Secret Service (GNOME Keyring / KWallet), or a passphrase |

The `tor/` subfolder holds Tor's public directory cache and onion-service
bookkeeping. The onion key itself is only ever in memory. Received files stay
encrypted in the database until you `/save` them.

**Updating:** a newer smail may change the data folder's format. This one then
says "created by a newer smail" instead of opening it, so keep using the newest
version.

**A lost identity cannot be recovered.** Run `smail export backup.smailid` and
keep the file and its passphrase somewhere safe.

## Advanced

`<data folder>/config.toml` (optional; `/tor` edits it for you):

```toml
tor = "only"                                       # off | on | only
relay_url = "https://relay.example.com"            # your own iroh relay
pkarr_relay_url = "https://dns.example.com/pkarr"  # your own pkarr relay
bridges = ["obfs4 192.0.2.55:443 <FINGERPRINT> cert=… iat-mode=0"]   # /bridge add
bridge_helper = 'C:\Tools\lyrebird.exe'          # only for obfs4/webtunnel bridges
notify = "flash"                                   # off | flash | on | preview (/notify)
autostart = true                                   # set by /startup on
```

Logging is off by default. Set `SMAIL_LOG=debug` to write `smail.log` in the
data folder. Message contents and secret keys are never logged.
