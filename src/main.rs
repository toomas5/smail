//! smail command-line entry point.
//!
//! `smail` with no arguments opens the chat screen, creating an identity on
//! first run. A few subcommands exist for scripting and backups.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use iroh::RelayUrl;
use smail::config::{Config, Language, ThemeName, Toggle, TorMode, UiMode};
use smail::engine::{Engine, EngineConfig, Event};
use smail::keystore::{KeyMode, Prompt};
use smail::paths::Paths;
use smail::profile::{self, Profile};
use smail::transport::iroh::IrohTransport;
use smail::transport::pkarr::{DEFAULT_PKARR_RELAY, PkarrDirectory};
#[cfg(feature = "tor")]
use smail::transport::tor::TorTransport;
use smail::transport::{Directory, Router, Transport};
use smail::ui::UiSettings;
use tokio::sync::mpsc;
use url::Url;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "smail",
    version,
    about = "Serverless, end-to-end encrypted messenger. Run without arguments to chat."
)]
struct Cli {
    /// Data folder to use (default: %APPDATA%\smail-data or ~/.local/share/smail-data).
    #[arg(long, global = true, env = "SMAIL_DATA_DIR", value_name = "DIR")]
    data_dir: Option<PathBuf>,
    /// Use your own iroh relay server instead of the public ones.
    #[arg(long, global = true, value_name = "URL")]
    relay: Option<String>,
    /// On first run, protect your data with a passphrase instead of the OS key store.
    #[arg(long, global = true)]
    passphrase: bool,
    /// Tor for this run: off, on (also reachable over Tor) or only (private
    /// mode). Overrides the saved setting (/tor in the chat screen).
    #[arg(long, global = true, value_enum, value_name = "MODE")]
    tor: Option<TorMode>,
    /// Start with the window minimised (used when starting at login, /startup).
    #[arg(long, global = true)]
    minimized: bool,
    /// Chat screen for this run: classic (full screen) or inline (messages
    /// printed into the terminal's scrollback). Overrides /ui.
    #[arg(long, global = true, value_enum, value_name = "STYLE")]
    ui: Option<UiMode>,
    /// Animations in the chat screen for this run (shimmer, fades): on or off.
    /// Overrides /effects. Off by default when NO_COLOR is set.
    #[arg(long, global = true, value_enum, value_name = "ON|OFF")]
    effects: Option<Toggle>,
    /// Colour theme for this run: classic, calm, contrast, light, mono,
    /// ocean, ember or pink. Overrides /theme. NO_COLOR means mono.
    #[arg(long, global = true, value_enum, value_name = "NAME")]
    theme: Option<ThemeName>,
    /// Language for this run (its code). Overrides /language.
    #[arg(long, global = true, value_enum, value_name = "CODE")]
    lang: Option<Language>,
    /// The chat to open (used by /restart).
    #[arg(long, hide = true, value_name = "ID")]
    open_chat: Option<String>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print your contact code.
    Code {
        /// Also print it as a QR code.
        #[arg(long)]
        qr: bool,
    },
    /// Send a contact request to someone (waits up to a minute for delivery).
    Add { code: String },
    /// Write a passphrase-protected backup of your identity.
    Export { file: PathBuf },
    /// Restore your identity from a backup (into an empty data folder).
    Import { file: PathBuf },
    /// Print the data folder location.
    Where,
    /// Permanently delete your identity, contacts and history from this computer.
    Wipe,
}

struct TermPrompt;

impl Prompt for TermPrompt {
    fn passphrase(&mut self, prompt: &str, confirm: bool) -> Result<Zeroizing<String>> {
        loop {
            let p = Zeroizing::new(rpassword::prompt_password(format!("{prompt}: "))?);
            if !confirm {
                return Ok(p);
            }
            let again = Zeroizing::new(rpassword::prompt_password("Repeat it: ")?);
            if *p == *again {
                return Ok(p);
            }
            eprintln!("They don't match. Try again.");
        }
    }

    fn info(&mut self, msg: &str) {
        eprintln!("{msg}");
    }
}

/// Read one line from standard input, trimmed. Windows PowerShell puts a UTF-8
/// byte-order mark in front of text it pipes into a program; drop it.
fn read_answer() -> Result<String> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().trim_start_matches('\u{feff}').trim().to_string())
}

fn init_logging(paths: &Paths) {
    // Logging is off unless SMAIL_LOG is set (e.g. SMAIL_LOG=debug). It never
    // records message contents or secret keys.
    let Ok(filter) = std::env::var("SMAIL_LOG") else { return };
    let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(paths.log()) else { return };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_writer(std::sync::Mutex::new(file))
        .with_ansi(false)
        .try_init();
}

/// Open the profile, creating one (with a few friendly lines) on first run.
fn open_or_create(paths: &Paths, cli: &Cli, prompt: &mut TermPrompt) -> Result<(Profile, bool)> {
    if profile::is_initialized(paths) {
        return Ok((profile::open_profile(paths, prompt)?, false));
    }
    println!("Welcome to smail. Setting up your identity…");
    print!("Pick a display name (optional, press Enter to skip): ");
    std::io::stdout().flush()?;
    let name = read_answer()?;
    let mode = if cli.passphrase { KeyMode::Passphrase } else { KeyMode::Auto };
    let p = profile::create(paths, mode, &name, prompt)?;
    println!("Done. Your keys were created and stored securely.");
    Ok((p, true))
}

fn tor_mode(paths: &Paths, cli: &Cli) -> Result<TorMode> {
    Ok(cli.tor.or(Config::load(&paths.config())?.tor).unwrap_or_default())
}

async fn start_engine(profile: Profile, paths: &Paths, cli_relay: Option<String>, tor: TorMode) -> Result<Engine> {
    let config = Config::load(&paths.config())?;
    let relay = cli_relay
        .or(config.relay_url.clone())
        .map(|u| u.parse::<RelayUrl>().with_context(|| format!("invalid relay URL {u}")))
        .transpose()?;
    let pkarr_url: Url = config
        .pkarr_relay_url
        .clone()
        .unwrap_or_else(|| DEFAULT_PKARR_RELAY.to_string())
        .parse()
        .context("invalid pkarr_relay_url")?;
    let identity = Arc::new(profile.identity);
    let (tx, rx) = mpsc::channel(256);
    let mut transports: Vec<Arc<dyn Transport>> = Vec::new();
    let mut directory: Option<Arc<dyn Directory>> = None;
    if tor.uses_direct() {
        let iroh = IrohTransport::bind(identity.net_secret(), relay, tx.clone()).await?;
        directory = Some(Arc::new(PkarrDirectory::new(iroh.endpoint(), pkarr_url)?));
        transports.push(iroh);
    }
    if tor.uses_tor() {
        #[cfg(feature = "tor")]
        transports.push(TorTransport::start(
            identity.signing_seed(),
            identity.public(),
            &paths.tor(),
            true,
            tx,
            &config.bridges,
            config.bridge_helper.as_deref(),
        )?);
        #[cfg(not(feature = "tor"))]
        bail!("this smail was built without Tor support; use --tor off");
    }
    let router = Arc::new(Router::new(identity.clone(), transports, directory));
    Ok(Engine::start(identity, profile.store, router, rx, EngineConfig::default()))
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().enable_all().build()?)
}

fn print_qr(code: &str) {
    use qrcode::render::unicode::Dense1x2;
    if let Ok(q) = qrcode::QrCode::with_error_correction_level(code.to_uppercase(), qrcode::EcLevel::L) {
        // Light modules drawn dark so it scans on dark terminal themes too.
        let s = q.render::<Dense1x2>().dark_color(Dense1x2::Light).light_color(Dense1x2::Dark).quiet_zone(true).build();
        println!("{s}");
    }
}

fn real_main() -> Result<()> {
    let cli = Cli::parse();
    let paths = Paths::resolve(cli.data_dir.clone())?;
    init_logging(&paths);
    let mut prompt = TermPrompt;

    match &cli.cmd {
        Some(Cmd::Where) => println!("{}", paths.dir.display()),
        Some(Cmd::Wipe) => {
            paths.lock_exclusive()?;
            println!("This permanently deletes your smail identity, contacts and history in");
            println!("  {}", paths.dir.display());
            println!("and removes its key from this account's key store. It cannot be undone.");
            print!("Type \"wipe\" to continue: ");
            std::io::stdout().flush()?;
            if read_answer()? != "wipe" {
                println!("Nothing was deleted.");
                return Ok(());
            }
            // Stop starting this profile at login.
            if Config::load(&paths.config()).map(|c| c.autostart).unwrap_or(false) {
                let _ = smail::desktop::set_autostart(false, &[]);
            }
            smail::keystore::destroy(&paths.keystore())?;
            for entry in std::fs::read_dir(&paths.dir)? {
                let path = entry?.path();
                if path.file_name().is_some_and(|n| n == "lock") {
                    continue;
                }
                let res = if path.is_dir() { std::fs::remove_dir_all(&path) } else { std::fs::remove_file(&path) };
                res.with_context(|| format!("deleting {}", path.display()))?;
            }
            println!("Done. Your smail data is gone.");
        }
        Some(Cmd::Code { qr }) => {
            let (p, _) = open_or_create(&paths, &cli, &mut prompt)?;
            let code = smail::code::encode(&p.identity.public(), &p.identity.pq_fp());
            println!("{code}");
            if *qr {
                print_qr(&code);
            }
        }
        Some(Cmd::Export { file }) => {
            paths.lock_exclusive()?;
            let p = profile::open_profile(&paths, &mut prompt)?;
            profile::export_identity(&p, file, &mut prompt)?;
            println!("Backup written to {}. Keep it and its passphrase safe.", file.display());
        }
        Some(Cmd::Import { file }) => {
            paths.lock_exclusive()?;
            let mode = if cli.passphrase { KeyMode::Passphrase } else { KeyMode::Auto };
            let p = profile::import_identity(&paths, file, mode, &mut prompt)?;
            println!("Identity restored: {}", smail::code::encode(&p.identity.public(), &p.identity.pq_fp()));
            println!("Contacts and history are not part of the backup; re-add your contacts.");
        }
        Some(Cmd::Add { code }) => {
            paths.lock_exclusive()?;
            smail::code::decode(code)?;
            let (p, _) = open_or_create(&paths, &cli, &mut prompt)?;
            runtime()?.block_on(async {
                let engine = start_engine(p, &paths, cli.relay.clone(), tor_mode(&paths, &cli)?).await?;
                let mut events = engine.subscribe();
                engine.add_contact(code)?;
                println!("Contact request queued. Trying to deliver it (up to 2 minutes)…");
                let delivered = tokio::time::timeout(Duration::from_secs(120), async {
                    while let Ok(ev) = events.recv().await {
                        if let Event::Notice(n) = ev
                            && (n.starts_with("Request delivered") || n.contains("already a contact"))
                        {
                            println!("{n}");
                            return true;
                        }
                    }
                    false
                })
                .await
                .unwrap_or(false);
                if !delivered {
                    println!("They seem to be offline. The request stays queued and is sent next time smail runs.");
                }
                engine.shutdown().await;
                Ok::<_, anyhow::Error>(())
            })?;
        }
        None => {
            // Where this smail.exe is, and when it was written: /restart
            // starts what's there then, and a newer file is a new version.
            let exe = std::env::current_exe().ok();
            let exe_time = exe.as_ref().and_then(|p| std::fs::metadata(p).ok()?.modified().ok());
            paths.lock_exclusive()?;
            if !std::io::IsTerminal::is_terminal(&std::io::stdout()) {
                bail!("the chat screen needs an interactive terminal (see `smail --help` for commands)");
            }
            if cli.minimized {
                smail::desktop::minimize_window();
            }
            let (p, first_run) = open_or_create(&paths, &cli, &mut prompt)?;
            let tor = tor_mode(&paths, &cli)?;
            let config = Config::load(&paths.config())?;
            let language = cli.lang.or(config.language).unwrap_or_default();
            smail::i18n::set(language);
            let notify = config.notify.unwrap_or_default();
            // Arguments that start this same profile again (for shortcuts).
            let profile_args = match &cli.data_dir {
                Some(_) => vec!["--data-dir".to_string(), std::path::absolute(&paths.dir)?.display().to_string()],
                None => Vec::new(),
            };
            if notify.toasts() {
                // Keeps the Start-menu shortcut that notifications need pointing at this exe.
                let args = profile_args.clone();
                std::thread::spawn(move || smail::desktop::prepare_notifications(&args));
            }
            if tor.uses_tor() {
                let via = if Config::load(&paths.config())?.bridges.is_empty() { "" } else { " through your bridges" };
                println!("Starting Tor{via}… (the first start can take a minute)");
            }
            let exit = runtime()?.block_on(async {
                let engine = start_engine(p, &paths, cli.relay.clone(), tor).await?;
                let settings = UiSettings {
                    config_path: Some(paths.config()),
                    tor,
                    notify,
                    minimized: cli.minimized,
                    ui: cli.ui.or(config.ui).unwrap_or_default(),
                    effects: match cli.effects {
                        Some(t) => t.on(),
                        None => {
                            config.effects.unwrap_or(true) && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
                        }
                    },
                    mouse: config.mouse.unwrap_or(false),
                    theme: cli.theme.or(config.theme).unwrap_or_default(),
                    language,
                    quiet: config.quiet,
                    asks_passphrase: smail::keystore::asks_passphrase(&paths.keystore()),
                    exe: exe.clone().zip(exe_time),
                    open_chat: cli.open_chat.as_deref().and_then(|h| {
                        let b = (0..h.len()).step_by(2).map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok());
                        b.collect::<Option<Vec<u8>>>()?.try_into().ok()
                    }),
                    no_color: std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
                    profile_args,
                };
                let res = smail::ui::run(engine.clone(), first_run, settings).await;
                engine.shutdown().await;
                res
            })?;
            // The runtime is gone by now, and with it everything that wrote
            // to the data folder.
            if let (smail::ui::Exit::Restart { open, tor }, Some(exe)) = (exit, exe) {
                let mut args = Vec::new();
                if cli.data_dir.is_some() {
                    args.extend(["--data-dir".to_string(), std::path::absolute(&paths.dir)?.display().to_string()]);
                }
                if let Some(relay) = &cli.relay {
                    args.extend(["--relay".to_string(), relay.clone()]);
                }
                if let Some(mode) = tor {
                    let mode = match mode {
                        TorMode::Off => "off",
                        TorMode::On => "on",
                        TorMode::Only => "only",
                    };
                    args.extend(["--tor".to_string(), mode.to_string()]);
                }
                if let Some(id) = open {
                    args.extend(["--open-chat".to_string(), id.iter().map(|b| format!("{b:02x}")).collect()]);
                }
                smail::paths::unlock();
                return restart(&exe, &args);
            }
        }
    }
    Ok(())
}

/// Start smail again in this window and end with it. On Windows this one
/// waits (the window belongs to it) and ignores Ctrl+C meanwhile; elsewhere
/// the new smail takes this one's place.
fn restart(exe: &std::path::Path, args: &[String]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(std::process::Command::new(exe).args(args).exec()).context("starting smail again")
    }
    #[cfg(not(unix))]
    {
        let mut child = std::process::Command::new(exe).args(args).spawn().context("starting smail again")?;
        #[cfg(windows)]
        // SAFETY: no handler routine; TRUE makes this process ignore Ctrl+C,
        // which the new smail handles itself.
        unsafe {
            let _ = windows::Win32::System::Console::SetConsoleCtrlHandler(None, true);
        }
        let status = child.wait()?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("smail: {e:#}");
            ExitCode::FAILURE
        }
    }
}
