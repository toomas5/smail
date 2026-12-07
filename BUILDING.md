# Building and testing smail

## Building

```text
cargo build --release                        # target/release/smail(.exe)
cargo build --release --no-default-features  # lighter build without Tor
```

Windows needs the Visual Studio C++ Build Tools.

## Testing

```text
cargo test                                # unit + end-to-end engine tests
cargo test --features net-tests           # + real QUIC over loopback
cargo test --features net-tests --test net -- --ignored --nocapture
                                          # + public n0 relays/pkarr, and real Tor
```

## Languages

Every file in `lang/` is built into smail; `build.rs` lists them. A file
starts with a header that says what it is:

```toml
language.code = "et"              # the file's name: lang/et.toml
language.name = "Eesti"           # shown in /language
language.date = "%d.%m %H:%M"     # a time on another day (chrono's format)
language.plurals = "one-other"    # one-other or polish
language.draft = true             # "draft translation" until a native speaker has read it
```

Then each English text and its translation, as in the other files. To add a
language, add its file and rebuild; to remove one, delete it. A language whose
plural rule isn't `one-other` or `polish` needs the rule added to `Plurals` in
`src/i18n.rs` first. `cargo test` checks that every translation has the right
number of forms and the same `{parts}` as its English.

## Supply chain

`cargo deny check` (known vulnerabilities, licences, sources; policy and the
reason for every exception in `deny.toml`) and `cargo vet` (which crates have
been reviewed by us or by Mozilla, Google and others whose audits we import; see
`supply-chain/`). CI runs both.

## Fuzzing

`fuzz/` throws random and malformed input at everything smail reads from other
people (network frames, encrypted messages, what contacts and group members send,
text and file names on screen, contact codes) and checks security rules as well
as crashes: forged messages never decrypt, strangers can't leave messages, only a
group's creator changes who's in it, nothing unsafe reaches the terminal. How to
run it: `fuzz/README.md`.

## Releases

Releases are built by `.github/workflows/release.yml` when a tag like `v0.2.0`
is pushed: static binaries for Windows and Linux, `SHA256SUMS`, and an optional
minisign signature.

## Reproducing a release

Release builds pin their tools and remove build-machine details, so you should
be able to rebuild a release and get the same bytes:

- Rust 1.100.1 and, for Linux, Zig 0.17.1 (`RUST_VERSION` and `ZIG_VERSION` in
  `release.yml`); the exact crate versions come from `Cargo.lock` (`--locked`);
- the checkout path and the crate download path are replaced by fixed ones
  (`--remap-path-prefix`), and Windows links with `/Brepro` (no timestamp).

To check a release, build the same tag with the same `RUSTFLAGS` as the
workflow and compare `sha256sum` against `SHA256SUMS`. This hasn't been verified
against a published release yet (there isn't one).
