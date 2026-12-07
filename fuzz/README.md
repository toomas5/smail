# Fuzzing smail

Coverage-guided fuzzing ([cargo-fuzz], libFuzzer) of everything smail reads
that someone else wrote. Each target also checks security rules, not just "no
crash": a broken rule is a panic, which the fuzzer reports like a crash.

| Target | What it feeds smail | Rules it checks |
|---|---|---|
| `frame` | Any bytes from anyone on the network | smail always answers with a well-formed frame; it hands out its keys only when asked |
| `session` | Forged or garbled encrypted messages, on a working session and as new sessions (with changed handshakes: keys, signatures, someone else's post-quantum key) | Nothing forged decrypts; no changed handshake is accepted; a refused message leaves the session byte-for-byte as it was |
| `contact` | Up to 8 messages in a row from a contact, someone known only from a group, or a stranger, as if they had got through the encryption, on a session made with their own post-quantum key or another one | Strangers can't leave messages, nor can someone who removed you; nobody becomes a contact by themselves; only a group's creator adds or removes people, and nobody takes over your group; a pinned post-quantum key never changes, and nothing from another key is taken; everything stored to be shown is clean; file names are safe |
| `text` | Messages, names and links as the screen draws them | No control, bidi or invisible characters reach the terminal; file names have no path, no characters Windows refuses, no leading dot |
| `code` | Pasted contact codes (only the long ones decode) and published address records | Codes decode only to valid keys and survive a round trip; only records signed by their owner are used |

The targets are in [`src/fuzz.rs`](../src/fuzz.rs). `cargo test` also runs each
one on its seeds and a few thousand random changes to them, so they keep
working between fuzzing runs.

## Running it

Needs the nightly toolchain and cargo-fuzz:

```
rustup toolchain install nightly
cargo install --locked cargo-fuzz
```

**Windows** (PowerShell, in this folder):

```
.\fuzz.ps1 contact 600     # one target for ten minutes (leave out 600: until Ctrl+C)
.\fuzz.ps1 all 1800        # all five at once, half an hour each
```

**Linux / macOS** (with AddressSanitizer):

```
cargo +nightly fuzz run contact corpus/contact seeds/contact -- -max_total_time=600
```

What the fuzzer learns is kept in `corpus/<target>` (not in git), so each run
carries on from the last. CI fuzzes each target for a minute on every push.

## When it finds something

The input is saved in `artifacts/<target>/` and the panic message says which
rule broke. To run it again, or to shrink it to the smallest input that still
fails:

```
cargo +nightly fuzz run -s none contact artifacts/contact/crash-…    # Linux: leave out -s none
cargo +nightly fuzz tmin -s none contact artifacts/contact/crash-…
```

Fix it, then add the input as a test (or as a seed) so it can't come back.

## Seeds

`seeds/<target>` holds real, valid examples of each input: messages of every
kind from each person, encrypted messages, links, look-alike addresses, file
names with paths. They're made by `smail::fuzz::seeds`; after changing the wire
format, write them again with:

```
cargo test --lib write_fuzz_seeds -- --ignored
```

The people in them (Bob, Alice, Carol, Dave) have fixed keys, so saved inputs
keep working from run to run. The writer doesn't delete old files, so empty the
`seeds` folders first.

## Windows notes

There's no AddressSanitizer here (`-s none`), so memory errors in C code
(SQLite) show only as crashes; Rust code is memory-safe anyway.

A broken rule ends the program with the C runtime's `abort` (`src/lib.rs`):
Rust's own abort is a "fast fail" on Windows that libFuzzer can't catch, so it
would stop without saving the input.

Two things make libFuzzer link on Windows:

- `sancov_sections.cpp` (built by `build.rs`) marks where the coverage
  counters begin and end. On Linux the linker does this; on Windows clang
  normally adds the same file, but Rust's libFuzzer doesn't have it.
- `fuzz.ps1` sets `-C link-arg=/FORCE:UNRESOLVED`, because the iroh-relay
  dependency also builds as a DLL that smail never uses and that DLL can't
  reach the fuzzer's hooks. The fuzz programs themselves link without
  anything missing.

[cargo-fuzz]: https://rust-fuzz.github.io/book/cargo-fuzz.html
