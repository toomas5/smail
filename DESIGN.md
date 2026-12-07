# smail protocol and design

This describes what is on the wire and on disk, for reviewers. The code is
the authority: `src/crypto/ratchet.rs`, `src/crypto/wire.rs`, `src/engine.rs`.

## Overview

```
 UI (terminal) ─▶ engine: contacts, outbox + receipts, files, verification, key changes
                    │ "connect me to identity X", then encrypted request/reply
                    ▼
                  sessions: PQXDH-style hybrid handshake ─▶ Double Ratchet (+ sparse ML-KEM ratchet)
                    │
                  router ─▶ iroh (QUIC, hole punching, relay fallback) + pkarr lookup
                    └────▶ Tor onion services (Arti); onion address = identity key
```

* **Identity** is an Ed25519 key plus an ML-DSA-65 key (FIPS 204). The contact
  code is the Ed25519 key, a fingerprint of the ML-DSA key and a checksum. The
  X25519 identity key, weekly-rotated prekeys and every session start are signed
  by both keys; network addresses by the Ed25519 key alone.
* **Pinning:** the first quantum-safe key smail sees for a contact (or the one
  in their code) is the only one it accepts from them. If another turns up,
  nothing is sent to or taken from it, and you're warned, until you compare
  words with `/verify`, which covers that key too.
* **Sessions** combine three X25519 results and an ML-KEM-768 shared secret
  (as Signal's PQXDH does), then run the Double Ratchet. Every 40 ratchet steps
  one side offers a new ML-KEM key and the other answers it, so post-quantum
  protection also recovers after a compromise.
* **Receipts.** The receiver proves it decrypted a message with a tag derived
  from that message's key. Retries resend the same encrypted bytes. Duplicates are
  recognised and answered with the same receipt, so every message arrives exactly once.
* **Verification:** both people compare 5 safety words while connected
  (commit/reveal SAS), so a man-in-the-middle gets a single guess. The words
  cover both people's quantum-safe keys.
* **Key-change blocking:** if a contact's key changes, sending is blocked until
  you verify them again.
* **Storage** is encrypted per record, including session state. Records are
  padded to size buckets, and dates and message order are kept inside the
  encryption, so a copied data folder shows little more than how many rows
  there are. Peers are indexed by a keyed hash, never by their identity key.
* **Display safety:** escape codes, invisible characters and text-direction
  tricks are stripped from everything a contact sends; file names are cleaned
  of paths, device names and control characters, and saving never overwrites
  an existing file.

## Keys

| Key | Type | Lifetime | Purpose |
|---|---|---|---|
| Identity `ID` | Ed25519 | permanent | the contact code; signs everything else (with `PQ_ID` where it matters); Tor onion key |
| Post-quantum identity `PQ_ID` | ML-DSA-65 | permanent | signs, together with `ID`, the bundle, prekeys and handshakes; its fingerprint is in the contact code |
| Identity DH `IK` | X25519 | permanent | handshake authentication; bound by a signed *bundle* |
| Prekey `SPK` + `PQPK` | X25519 + ML-KEM-768 | rotated weekly, deleted after 3 weeks | handshake |
| Ratchet keys | X25519 | per ratchet step | Double Ratchet |
| PQ ratchet keys | ML-KEM-768 | per re-key | sparse post-quantum ratchet |
| Network key | Ed25519 (iroh) | permanent | QUIC endpoint; bound by a signed address record |

Every signature uses a domain-separation prefix `smail/<context>\0`.

**Hybrid signatures.** The bundle (`bundle`), signed prekeys (`prekey`) and
the initiator's handshake signature (`init`) are signed
twice over the same prefixed bytes: Ed25519 by `ID` ‖ ML-DSA-65 (FIPS 204,
context string `"smail"`) by `PQ_ID`, 64 + 3309 bytes. Both halves must verify,
and their sizes are checked exactly. A forgery needs both: Ed25519 against
today's attackers, ML-DSA against a future quantum computer. ML-DSA is
`libcrux-ml-dsa`, from the same formally verified family as the ML-KEM in use.
The bundle is signed deterministically (FIPS 204's variant with zero
randomness), so it's the same on every start; everything else is hedged.
Address records (`addr`) are Ed25519 only: see the limitations.

**The bundle** is `{ID, IK, created_ms, PQ_ID's public key (1952 bytes),
signature}` over `ID ‖ IK ‖ created_ms ‖ PQ_ID`, so each key vouches for the
others. **The post-quantum fingerprint** `pq_fp = SHA-256("smail/pq-fp\0" ‖ PQ_ID)`
stands for `PQ_ID` in contact codes, transcripts, pins and verification words.

**Identity files** are sealed with AAD `smail/identity-file` under
`HKDF(master, "smail/identity")`; backups (`smail export`) start with the magic
`SMAIL-ID` and are sealed under a passphrase (Argon2id). Both hold the `PQ_ID`
seed.

## Handshake (PQXDH-style)

The initiator A asks B for `GetBundle` and receives B's signed bundle (`IK_B`)
and signed prekey (`SPK_B`, `PQPK_B`). Delivery always needs B online, so this
is always possible. A computes:

```
DH1 = X25519(IK_A, SPK_B)    DH2 = X25519(EK_A, IK_B)    DH3 = X25519(EK_A, SPK_B)
(CT, SS) = ML-KEM-768.Encaps(PQPK_B)
info = "smail/pqxdh" ‖ ID_A ‖ ID_B ‖ pq_fp_A ‖ pq_fp_B ‖ IK_A ‖ IK_B ‖ SPK_B ‖ EK_A
       ‖ H(PQPK_B) ‖ H(CT) ‖ prekey_id
SK  = HKDF-SHA256(salt = 0^32, ikm = 0xFF^32 ‖ DH1 ‖ DH2 ‖ DH3 ‖ SS, info)
AD  = "smail/ad" ‖ ID_A ‖ ID_B ‖ IK_A ‖ IK_B
session id = SHA-256("smail/sid" ‖ EK_A ‖ CT)[..16]
```

A first checks B's bundle and prekey signatures (hybrid, so B is authenticated
against a quantum attacker too: only B can decapsulate `CT`). The transcript
names both people's post-quantum keys.

A attaches `InitHeader {A's bundle, prekey_id, EK_A, CT, sig}` to each message
until it hears back, where `sig` is A's hybrid signature (`init`) over
`info`. B verifies A's bundle against the sender identity, then `sig`, *before*
deriving anything: a quantum attacker can't start a session in A's name (the
X25519 terms alone wouldn't authenticate A against one). B then derives the same `SK`, and
keeps the session only if the first message decrypts *and* the engine accepts
it. Strangers' junk therefore creates no state.

Each session records the `pq_fp` of the peer key that authenticated it
(`Session::peer_pq`); which key is trusted for a person is the engine's
decision (next section).

## Pinning post-quantum keys

`Contact.pq_fp` is the one post-quantum key accepted for a contact. It's set:

* from a long contact code, when someone is added by it;
* on first sight otherwise: the first session with them (either direction), the
  bundle in their contact request when it's accepted, or a group's member list
  (`GroupPeer` records);
* by a successful verification (`/verify`), to the key the words covered.

A session made with another key carries nothing but verification: the receiver
refuses everything else (`NotAContact`), except a contact request from an
existing contact, which is answered with our public profile so that the two can
still get to `/verify`. We don't send on such a session either, except verification and that answer; fetching a bundle with another key
for anything else fails. Both show the user, once per run: "…'s quantum-safe key
doesn't match the one you know…". A profile, request or accept whose bundle has
a different key than the session it came on is refused (`Invalid`).

When verification re-pins a contact, frames cached for retries (encrypted for
the old key) are dropped and encrypted again.

## Verification words (SAS)

`/verify` is a commit-then-reveal SAS (vodozemac's, as Matrix `m.sas.v1`): the
responder commits to its ephemeral key before seeing the initiator's, so a man
in the middle gets one live guess (2^-55) per attempt, which both users see
fail. Five BIP39 words come from `HKDF(X25519(ephemerals), info)` with

```
info = "SMAIL_SAS" | ID_I | pq_fp_I | key_I | ID_R | pq_fp_R | key_R | txn
```

and each side's MAC (`SMAIL_SAS_MAC`) covers both identities and both
`pq_fp`s. Each side uses its own `pq_fp`, and for the other side the key of the
session that carried their `Key` message. So matching words confirm the
post-quantum keys too, and that's the key pinned when both confirm.

## Double Ratchet with a sparse PQ ratchet

This follows the Signal specification:

* `KDF_RK(rk, dh [, ss]) = HKDF(salt = rk, ikm = dh ‖ ss, info = "smail/rk" | "smail/rk+pq")`
* `KDF_CK`: `ck' = HMAC(ck, 0x02)`, `mk = HMAC(ck, 0x01)`.
* Each message is encrypted with XChaCha20-Poly1305 under `HKDF(mk, "smail/msg")`,
  with a random nonce. Its AAD is `AD ‖ header`.
* At most `MAX_SKIP = 1000` keys are skipped per chain, and at most 2000 are
  stored per session. Skipped keys expire after 30 days.

**PQ ratchet.** After 40 DH ratchet steps without a PQ mix, a party creates an
ML-KEM key pair. It puts the public key (`offer {id, pk}`) in the header of every
message it sends until the offer is answered. The peer handles the DH ratchet
step for that chain, encapsulates to `pk` and mixes `SS` into the KDF for its
*new sending chain*. It also sends `reply {id, CT}` in every header of that
chain. The offerer decapsulates when it handles that chain's DH step, and mixes
`SS` into the KDF for its *receiving chain*. These are the same root-chain step
on both sides.

The usual DR property makes this sound: a party's next ratchet key only appears
after it has handled the peer's previous one. So each offer is answered exactly
once. A reply for an unknown offer is an error.

`decrypt` works on a copy of the state and commits only on success, so tampered
or replayed messages change nothing.

## Frames (protocol version 1)

```
Frame   = postcard { v: u8 = 1, kind: u16, data: bytes }
  1 GetBundle {to}         2 Bundle {bundle, prekey, ext}
  3 Msg {sender, recipient, session, init?, msg: {header, nonce, ct}}
  4 Ack (16-byte tag)      5 Refused {code, arg}
Envelope (plaintext of msg) = postcard { msg_id, ts, kind: u16, data, ext: [(id, bytes)] }
  1 Text  2 ContactRequest  3 ContactAccept  4 Profile  5 Sas  6 FileOffer  7 FileChunk
  8 GroupInvite  9 GroupJoin  10 GroupRoster  11 GroupText  12 GroupLeave
  0x8001 Offline           (kinds with bit 0x8000 may be dropped by a smail that doesn't know them)
  0x8002 FileCancel {file_id, by_sender, ext}   (the rest of a file isn't
         coming, or won't be taken; the receiver then drops late parts)
  0x8003 ContactRemoved    (I removed you as a contact, or withdrew my request)
```

Rules that let later versions add things:
* An unknown frame kind gets `Refused(Unsupported)`.
* Another protocol version gets `Refused(Version(1))`. Talking to a peer with
  another version fails like any other connection attempt ("they use an
  incompatible smail version", in the log).
* Keys and signatures of the wrong size are refused while reading (bundles in
  key replies, handshakes, profiles and member lists).
* An unknown envelope kind is acked: ignorable kinds are dropped, others are shown
  as "needs a newer version".
* New fields go into `ext` lists.

The iroh ALPN is `smail`. It names the application, not the version, so a peer
with another version still connects and is refused by version instead of
looking offline.

## Delivery and receipts

1. Connect first (`Router::connect`). Encryption happens only once the peer is
   reachable, so offline peers never cause skipped keys.
2. Reliable messages (text, requests, accepts, file offers and chunks) are
   encrypted once. The frame and its expected ack tag are cached, sealed, in
   the outbox entry. Retries resend the identical bytes.
3. The receiver answers `Ack(tag)` with `tag = HMAC(mk, "smail/ack")[..16]`.
   Only something holding the message key can produce it. The receiver records
   `(peer, H(frame)) → tag`, so duplicates get the same receipt without
   decrypting again. It also dedupes on `msg_id`, in case a message had to be
   re-encrypted for a new session.
4. `Refused(UnknownSession)` makes the sender drop that session, start a new one,
   and re-encrypt its cached entries.
5. **Links are reused.** `Router::link` keeps an open link per peer until it has
   been idle for 100 s, and callers asking for the same peer at the same time
   share one connection attempt (and its failure). A request that fails on a
   reused link is retried once on a fresh one; this is safe because outbox
   frames are resent byte for byte and other envelopes are deduplicated by id.
   Within one attempt, no route is tried twice.
6. **Routes come from the peer's latest addresses.** Every record one run
   publishes carries the same `seq`, so the records with the highest `seq` are
   the transports the peer uses now; older ones are ignored when dialling. A
   profile (request, accept, ping) lists all current addresses and *replaces*
   what the router knew; directory lookups merge. The address implied by the
   identity (the onion address) is tried only when none of the peer's known
   addresses is one we can use (nothing known yet, or they last used a transport
   we don't have now, as after one side switches to Tor only), or for someone
   we've sent a request to, who can't tell us yet.
7. **Retry timing depends on what reaching the contact costs.** A contact counts
   as a Tor contact only if their latest addresses offer nothing cheaper that we
   have (and a directory lookup couldn't find something). Direct contacts are
   retried from 5 s doubling to 5 min and pinged every 5 min while offline; for
   them, Tor routes are spaced out separately (1 min doubling to 30 min after a
   failure, reset when we hear from them), so retries don't turn into Tor
   traffic. For Tor contacts a failed attempt costs descriptor downloads and
   several circuits, so retries start at 1 min and double to 30 min, and so does
   the offline ping. Fast retries aren't needed for prompt delivery: a peer that
   starts pings its contacts, and any accepted message from a contact flushes
   our outbox to them at once.
   **Adding someone** is the exception, until both sides know each other: our
   request isn't delivered, or our acceptance of theirs isn't. The other side
   can't ping us then, so over Tor these are retried from 10 s doubling to
   2 min, and the offline ping stays at 5 min.
8. **Presence.** A contact who was online gets one quick re-check (15 s) after a
   failed attempt before being shown offline. Changes of a known state are
   announced (`Event::OnlineChanged`); the first check after starting isn't.
9. **Direct connections never wait for Tor.** While a transport is starting
   (Tor bootstrapping, at most 90 s) its routes are skipped; only when *every*
   transport is starting (Tor-only mode) does delivery wait. When the last
   transport finishes starting, all retry delays are cleared and every contact
   is pinged, so contacts only Tor can reach are tried at once.
10. **Failures say why** (`DialError`: no address, Tor still starting, not found
   on Tor, offline). The engine keeps the last reason per contact to explain a
   pending request in the UI.
11. **Messages remember their path.** A sent message records the kind of the
   link that got its receipt, a received one the transport it arrived on
   (`StoredMessage::via`), so the chat can show what went over Tor. It is the
   last field of the record.
12. **Taken back means not sent.** An entry is sealed in the same transaction
   that stores its frame, and only if it's still in the outbox then: one
   cancelled, cleared or taken back while a session was being set up for it is
   never sent.

## Adding and removing contacts

Nobody becomes a contact without both people saying yes.

* **States** (`ContactState`): `RequestSent` (we asked, no answer yet),
  `Active`, `KeyChanged` (sending blocked until `/verify`), `GroupPeer` (hidden:
  someone known only from a group, or someone we removed who hasn't been told
  yet) and `RemovedUs`.
* **Requests.** A request from someone we asked too is accepted at once (we
  both said yes). Every other request waits in `/requests`, whoever it's from: a
  stranger, a group member, someone we removed, someone who removed us, or a
  contact asking again. A contact who asks again doesn't have us any more (they
  removed us, or lost their profile), so an `Active` one becomes `RemovedUs`
  until we accept. Accepting keeps their record, chat and sessions (a changed key
  still needs `/verify`). Adding someone who has asked us is accepting.
* **Removing** (`/delete`) an `Active`, `KeyChanged` or `RequestSent` contact
  queues `ContactRemoved` for them (for `RequestSent` it withdraws our request:
  their pending request disappears; a request that was never delivered is just
  dropped, with nothing to tell). Until it's delivered, the record stays as a
  hidden `GroupPeer` without history; once it's acknowledged (or refused with
  `NotAContact`: they don't have us anyway) the record is pruned, unless we're
  in a group together. Adding them again before that cancels the notice.
* **Being removed.** `ContactRemoved` from a contact makes them `RemovedUs`: the
  chat stays, with a banner; nothing is sent to them one to one (no texts, files,
  pings or verification); what was queued for them is marked not sent
  (`MsgStatus::NotSent`, files `Failed`); files arriving from them are given up.
  Group messages go on. Their messages one to one are refused (`NotAContact`).
  `/add` on its own in their chat asks them again; removing them then deletes
  them at once, since there's nobody to tell.
* **Both at once.** If each removes the other, each notice finds a hidden
  record (or none) and both sides end up with nothing.
* A message from someone we asked still counts as their yes (an accept can be
  lost). So if we remove someone and add them again at once, a message they sent
  before hearing of it can make them `Active` for us early; they see our request
  until they accept, and our messages wait until then.

## Files

`FileOffer {file_id, name, size, sha256, chunks}` is followed by
`FileChunk {file_id, index, data ≤ 192 KiB}`. Each is a separate reliable
message, sent in order over one connection.
* The receiver checks each chunk's size against the offer and stores chunks
  sealed in `file_chunks`.
* It verifies SHA-256 when the last chunk arrives.
* `/save` writes the file under a cleaned name to the downloads folder, never
  overwriting an existing file, then deletes the stored chunks.
* Limit: 100 MB per file.

## Groups

Groups use **pairwise fan-out**: a group message is a `GroupText {gid, text}`
encrypted and sent to each other member separately, over the ordinary 1:1
sessions, outbox, receipts and retries. MLS was not used: it needs a delivery
service to order commits, which a serverless design doesn't have, and it would add
a large new library. Consequences:

* A group message has exactly the protection of a 1:1 message (PQXDH, Double
  Ratchet, sparse ML-KEM ratchet, exactly-once receipts). There is no group key.
* Cost grows with the number of members, so groups are capped at 16 people and
  group files at 25 MB (each member's copy is queued separately).
* **Consistency is per recipient.** A sender can send different texts to
  different members, and members can't tell. This is inherent in fan-out (Signal's
  groups have the same property).

**Membership.** The creator is the group's `admin`, the only one whose member
lists (`GroupRoster {gid, name, admin, version, members, ext}`) are accepted.
* A list is applied only from the current admin, with a higher `version`, and
  only if it names the admin as a member. Duplicates are dropped.
* Invitations (`GroupInvite {gid, name, version, member_names}`) are accepted
  only from an accepted contact (at most 20 pending). They carry names only:
  members' keys and addresses come with the member list, after the invitee says
  yes (`GroupJoin {gid}` to the admin, who must have invited them).
* Each member entry carries the identity, the member's own name (never the
  admin's private nickname for them), their signed `IdentityBundle` (checked with
  `verify_for`) and signed address records (filtered as usual).
* `GroupLeave {gid}` goes to every member. The admin then sends a new list. A
  list's `ext` id 1 names members who left by themselves, so the chat says "X
  left" rather than "removed" whichever message arrives first.
* When the admin leaves, their last list names the next member (in join order)
  as admin.
* Every change appears in the chat as a notice, so a member can't be added
  silently.

**Members who aren't contacts.** A member list creates a hidden contact record
in state `GroupPeer` for every member who isn't already a contact. It reuses the
1:1 machinery unchanged (sessions, presence pings, retries, Tor routing).
* GroupPeers are not in the contact list, and the UI shows them as `~name`.
* Their 1:1 texts, files and SAS messages are refused (`NotAContact`).
* A contact request from them is an ordinary pending request, never
  auto-accepted.
* A contact's own record is never overwritten by what the admin says about them.
* GroupPeer records that are in no joined group and have nothing queued are
  deleted (outside message handling, which holds the session lock).
* Members learn each other's connection addresses, which the invitation says
  before joining.

**Delivery details.**
* A member who can't take a group message yet (its list is still on the way) refuses
  it (`NotAContact`/`Busy`). The sender drops the cached frame, skips the entry for
  this round, and re-encrypts it later under the same wire id. One stuck group
  message never holds up 1:1 messages to the same person.
* Groups that were left or deleted keep a tombstone (`Gone`), so late messages
  are acknowledged and dropped instead of being retried for ever.
* Group files are ordinary `FileOffer`s with `ext` id 1 = the group id; chunks
  are matched by file id as in 1:1 chats and stored under the group's chat.

## Tor

The onion service key is the identity key, loaded into Arti's *in-memory*
keystore. Tor uses the identity key of a v3 onion service only to derive blinded
keys, never to sign anything directly, so its signatures can't be confused with
smail's. Any contact code therefore maps to an onion address, and private mode
needs no directory.
* One link is one Tor stream to virtual port 1, carrying `u32` length-prefixed
  request/reply frames.
* `tor/` holds only Tor's public consensus cache and non-secret service state.
* **Bridges** (`bridges` in `config.toml`): Tor enters the network only through
  the listed bridges. Plain bridges use Arti's built-in support. For disguised
  ones, the bridge lines' transports (obfs4, webtunnel, …) are registered with
  the configured helper program (`bridge_helper`, e.g. lyrebird), which Arti
  starts on demand as a managed pluggable transport. Onion services work the
  same over bridges.

## Storage

Data format 1. Every value is `XChaCha20-Poly1305(key, nonce, pad(postcard(value)))`
with `key = HKDF(master, "smail/db")` and AAD `smail/db/<table>\0<pk>`.

* **Padding:** `value ‖ 0x80 ‖ 0x00…`, up to 256 bytes minimum, then powers of
  two up to 4 KiB, then Padmé buckets (at most ~6 % overhead). Typical messages,
  names and contacts all have the same size. Small fixed-size records (dedupe
  dates) only get the `0x80` mark.
* **No order or counters:** `messages` and `outbox` are `WITHOUT ROWID` tables
  keyed by random ids, so neither a conversation's order nor the number of
  messages ever stored can be read from the file. Rows are sorted after
  decryption by their timestamps (strictly increasing per process).
* **No readable dates:** the day of each dedupe entry (`seen`, `frames`) is
  inside the sealed value. Pruning (entries older than 120 days) decrypts them,
  so it runs hourly.
* Tables: `meta(k, v)`, `contacts(id, v)`, `messages(id, contact, v)`,
  `outbox(id, contact, v)`, `seen(contact, id, v)`, `requests(id, v)`,
  `sessions(peer, id, v)` (up to 4 per peer), `frames(peer, hash, v)`,
  `file_chunks(file, idx, contact, v)`, `groups(id, v)`. A group's
  messages are stored under the group's random local id, like a contact's.
* **New fields** need a new format number: records are read in exactly the
  shape they're written in.
* `peer` is `HMAC(db_key, identity)[..16]`, so the file never contains contacts'
  identity keys in the clear. `contact` is a random local id.
* **What remains visible:** row counts per table, which rows belong to the same
  (random) contact id, the number of chunks of a stored file, and meta key
  names.
* **Format checks:** SQLite's header marks the file as smail's (`PRAGMA
  application_id` = `0x736D6169`, "smai") and holds the format number (`PRAGMA
  user_version`), both readable without the key; the sealed `check` record holds
  it too. They're checked before the passphrase is asked for and before anything
  is written. A folder from a newer smail is reported as "created by a newer
  smail"; any other database smail didn't make is "data smail can't open" with
  how to start over (`smail wipe`, or `--data-dir` and an empty folder), and is
  left byte for byte as it was. Backups with another magic are "not a smail
  identity backup", and contact codes of another version are refused.

## Known limitations

* **What stays classical.** Address records and pkarr announcements are signed
  with Ed25519 only: an ML-DSA signature (3.3 KB) doesn't fit pkarr's 1000-byte
  packets. A quantum attacker could forge where someone is reachable, which
  misdirects or blocks traffic but can't read or fake messages (sessions are
  authenticated by both keys). Tor's own keys and iroh's transport TLS are
  classical too, which affects only the privacy of the connection, not of the
  messages.
* **First contact without a contact code.** Someone whose request is accepted
  is pinned on first contact. A quantum attacker active at exactly that moment
  could get their own key pinned; comparing words with `/verify` would show it.
* **Session starts aren't deniable.** The initiator's handshake signature lets
  the responder prove that the initiator started a session with them (not what
  was said). smail doesn't claim deniability.
* **Sizes.** A key reply is about 10 KB. Messages carry about
  10 KB more (the init header) until the first reply. A full 16-person member
  list is at most about 95 KB, well under the 512 KiB frame limit.
* The weekly prekey is reused for every session started that week. The ratchet
  gives forward secrecy from the first reply onwards, and deleting old prekeys
  covers the first messages after 3 weeks.
* The combination of primitives has not been independently reviewed.
