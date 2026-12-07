# smail

A simple, secure, **serverless** messenger for the terminal (Windows and Linux).
Download one file, run it, add a friend, chat. No account, no phone number,
no email, no central server.

![smail: the contact list and a chat](docs/screenshots/main.png)

| A theme (Pink) | A contact request (Ember) | The inline chat screen |
|---|---|---|
| ![Pink theme](docs/screenshots/theme-pink.png) | ![Contact request](docs/screenshots/request-ember.png) | ![Inline screen](docs/screenshots/inline.png) |

What it does:

* **Post-quantum, forward-secret encryption.** Sessions start with a hybrid
  X25519 + ML-KEM-768 handshake, then use the Double Ratchet: every message has
  its own key, deleted after use. Fresh post-quantum keys are mixed in as you chat.
* **Quantum-safe identities.** Everyone also has an ML-DSA-65 signing key,
  which signs alongside the classical one, so not even a future quantum computer
  could pass as one of your contacts. Contact codes name it too.
* **Private mode over Tor.** `/tor only` hides your IP address from contacts and
  servers. Your contact code is also your onion address, so no lookup server is involved.
* **File sending.** `/send <path>` sends files up to 100 MB. Transfers resume
  after restarts and are checked on arrival.
* **Group chats** for up to 16 people, still without a server: every message is
  encrypted separately to each member over the same post-quantum sessions.
* **Built to grow.** Later versions can add message types and fields without
  breaking this one.

> **Status: experimental.** The cryptographic primitives come from audited or
> formally verified libraries (RustCrypto, dalek, vodozemac, libcrux, Arti), but
> how smail combines them has not been independently reviewed. Don't rely on it
> where a mistake could hurt someone.

## Quick start

```text
smail            # Windows: smail.exe
smail --tor only # private mode for this run
```

On first run smail creates your keys, stores them in the OS key store, and
shows your **contact code** (`smail1…`, about 116 characters). Then:

1. **Share your code** any way you like (`/code` shows it again, with a QR).
2. **Add a friend** by pasting theirs: `/add smail1…`. They get a request and accept it.
3. **Verify**: while you're both online, type `/verify`. Both screens show the same
   5 words. Compare them on a call or in person, then press `y`.

Messages and files for someone who is offline wait in your outbox. They are
delivered automatically the next time you're both running smail.

## Everyday commands

| Command | |
|---|---|
| `/code` | show your contact code and QR |
| `/add <code>` | send a contact request |
| `/requests` | accept or ignore contact requests and group invitations |
| `/verify` | compare safety words with the selected contact |
| `/send <path>` · `/save` | send a file · save the newest received file to Downloads |
| `/group <name>` | start a group chat |
| `/tor off\|on\|only` | network mode (`only` hides your IP address) |
| `/settings` | language, theme, alerts, Tor and more, in one dialog |
| `/help` · `/quit` | every command and key · exit |

Keys: `↑`/`↓`/`Tab` switch contact, `PgUp`/`PgDn` scroll, `Alt+Enter` new line.

**[GUIDE.md](GUIDE.md) explains everything else:** all the commands, formatting and
links, themes, languages, group chats, the two chat screens, Tor modes and bridges,
alerts, the command line and your data.

## Security model

**Protects against:** network eavesdroppers and relays reading messages ·
"record now, decrypt later" with a future quantum computer · reading past
messages with keys stolen later (forward secrecy) · keys stolen in the past, once
both sides have replied (post-compromise security) · impersonation after
verification · silent key substitution · someone who has your data folder but not
your key store or passphrase · hostile message content · (with `/tor only`)
anyone learning your IP address.

**Does not protect against:** malware on your computer or someone using your
unlocked account · skipping verification · traffic analysis by someone who can
watch both ends of a Tor circuit · (without Tor) your IP address and online
times being visible to contacts, the members of your groups, and relays · a group's
creator adding someone you'd rather not talk to (you see it in the chat) · a
quantum attacker forging where someone can be reached (address announcements are
signed with Ed25519 only: it can block or misdirect traffic, not read or fake it)
· a quantum attacker active at the very moment you first talk to someone
whose request you accepted (`/verify` shows it).

How smail does all this: [DESIGN.md](DESIGN.md).

## Your data

Your messages, contacts, files and keys are stored encrypted in
`%APPDATA%\smail-data` (Linux: `~/.local/share/smail-data`). The key that opens
them is in the OS key store or behind a passphrase.

**A lost identity cannot be recovered.** Run `smail export backup.smailid` and
keep the file and its passphrase somewhere safe.

## Building

```text
cargo build --release   # target/release/smail(.exe)
```

Windows needs the Visual Studio C++ Build Tools. Tests, fuzzing, the supply-chain
checks and reproducing a release: [BUILDING.md](BUILDING.md).

## Security issues

Please report them privately, not as a public issue: see [SECURITY.md](SECURITY.md).

## License

Either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
Unless you say otherwise, anything you contribute is licensed the same way.
