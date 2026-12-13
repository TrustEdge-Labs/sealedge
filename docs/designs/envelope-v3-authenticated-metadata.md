<!--
Copyright (c) 2025 TRUSTEDGE LABS LLC
This source code is subject to the terms of the Mozilla Public License, v. 2.0.
If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

Project: sealedge — Privacy and trust at the edge.
-->

# Envelope v3 — authenticate envelope-level metadata

Status: **APPROVED (with amendments) + Amendment 1 (key separation) REVISED PER
REVIEW — ready to implement.** Tracks cyberscan finding #1, P1b, and
security-review finding M2 (signing/DH key separation). Breaking wire-format
change; implement deliberately.

## Problem

`Envelope::verify()` (crates/core/src/envelope.rs) authenticates **only** the
per-chunk signatures (each `NetworkChunk`'s Ed25519 signature over
`blake3(manifest_bytes)`) and the chunk sequence. Several envelope-level header
fields are **cleartext, unsigned, and absent from the AEAD AAD** (AAD covers
header_hash, seq, nonce, manifest_hash, chunk_len — format.rs:304):

- `beneficiary_key_bytes` — the recipient identity.
- `hkdf_salt`, `metadata` — key-derivation salt and envelope metadata.

Chunk signatures verify against `verifying_key_bytes` (the issuer/signer) but never
bind `beneficiary_key_bytes`.

### Consequence

`beneficiary_key_bytes` is malleable: take any public envelope (Alice→Bob), rewrite
its beneficiary to an attacker key, and `verify()` still returns `true`. This makes
`signature_continuity_screen`'s issuer→beneficiary continuity check graftable. (The keyed
`verify_receipt_chain_with_keys` already mitigates this for verifiers holding the
decryption keys, via `prev_envelope_hash == prev.hash()` where `hash()` covers the
whole envelope — but a *public* verifier, and `verify()` itself, cannot detect it.)

## Amendment 1 — signing/DH key separation (M2), folded into v3

### Problem (M2)

v2 derives the envelope encryption key from the **signing** key:
`derive_shared_encryption_key` converts the issuer's Ed25519 `SigningKey` to an
X25519 static secret (`to_scalar_bytes()`) and the beneficiary's Ed25519
`VerifyingKey` to a Montgomery point, then ECDH → HKDF. One key pair therefore
does two jobs — Ed25519 signatures and X25519 key agreement — a key-separation
violation: a signing-key compromise is also a confidentiality compromise, and
signing-key material participates in key derivation. The C4 archive redesign
already established the correct pattern for `.seal` archives (independent
X25519 key-agreement key in SEALEDGE-KEY-V2); the Envelope layer never got the
treatment.

`auth.rs` derives transport session keys from the same conversion
(auth.rs:294). That is the same pattern in a different wire protocol (TCP/QUIC
mutual auth) and is **out of scope here** — tracked as a follow-up batch so this
one stays shippable.

### Fix

v3 separates the roles at the wire level:

- `sender_ka_bytes: [u8; 32]` — **NEW**: the issuer's X25519 key-agreement
  public key. Required because the beneficiary needs the sender's KA public
  to derive the shared secret (DH commutativity); v2 obtained it by converting
  `verifying_key_bytes`, which v3 forbids.
- `beneficiary_id_bytes: [u8; 32]` — the beneficiary's Ed25519 **identity**
  public key (renamed from `beneficiary_key_bytes`). Identity stays Ed25519 so
  the business layer (`OwnershipReceipt`) and the issuer→beneficiary
  continuity logic are unchanged.
- `beneficiary_ka_bytes: [u8; 32]` — **NEW**: the beneficiary's X25519
  key-agreement public key.
- `verifying_key_bytes` — unchanged: issuer Ed25519 public key; now used for
  **signatures only** (chunk signatures + `header_sig`).

The Ed25519→X25519 conversion (`to_scalar_bytes`/`to_montgomery`) is deleted
from the **v3 path**. DH is native X25519 (`StaticSecret` × `PublicKey`)
with the low-order/all-zero shared-secret rejection retained. The HKDF `info`
parameter is bumped to `"SEALEDGE_ENVELOPE_V3"` (new domain: new IKM, new
purpose).

**The legacy v2 derivation is preserved verbatim** in `LegacyEnvelopeV2`:
`to_scalar_bytes`/`to_montgomery` conversion and the existing info string
`"SEALEDGE_ENVELOPE_V1"` (yes, V1 — that is what v2 envelopes were sealed
with; changing it would make every existing v2 envelope undecryptable). The
legacy path is read-only: it can verify/unseal/hash existing v2 envelopes but
never seal new ones.

Binding **both** beneficiary keys (id + ka) in the signed preimage keeps the
authenticated-beneficiary property covering the actual DH identity, and lets
the chain's party-authenticity check stay on Ed25519 bytes
(`receipt.beneficiary == envelope.beneficiary_id()`).

### API (swap-resistant)

`sender_ka_bytes` and `beneficiary_ka_bytes` are the same type at the call
site — positional parameters invite a silent swap (fail-closed at unseal,
but confusing). v3 `seal` therefore takes named party structs:

```rust
pub struct IssuerKeys<'a> {
    pub signing: &'a SigningKey,   // Ed25519 identity + signatures
    pub ka: &'a StaticSecret,      // X25519 key agreement
}
pub struct BeneficiaryKeys<'a> {
    pub id: &'a VerifyingKey,      // Ed25519 identity
    pub ka: &'a PublicKey,         // X25519 key agreement
}

Envelope::seal(payload, issuer: IssuerKeys<'_>, beneficiary: BeneficiaryKeys<'_>)
```

`unseal(&self, beneficiary_ka: &StaticSecret)` — the beneficiary's KA secret,
DH against the envelope's `sender_ka_bytes`. `beneficiary_id()` returns the
Ed25519 identity key; `beneficiary_ka()` the X25519 public key.

### A2 amended — frozen header preimage (v3, normative)

Replaces the A2 field list. Fields, exact order, encoding **bincode
little-endian** (all fixed-width — equivalent to plain concatenation):

1. `version: u8` (= 3) — must be inside the preimage (A3).
2. `verifying_key_bytes: [u8; 32]` — issuer Ed25519 public key.
3. `sender_ka_bytes: [u8; 32]` — issuer X25519 KA public key.
4. `beneficiary_id_bytes: [u8; 32]` — beneficiary Ed25519 identity key.
5. `beneficiary_ka_bytes: [u8; 32]` — beneficiary X25519 KA public key.
6. `hkdf_salt: [u8; 32]` — exactly these 32 bytes, no length prefix.
7. `metadata`, fixed order: `created_at: u64`, `payload_size: u64`,
   `chunk_count: u32`, `aead_algorithm: u8`, `signature_algorithm: u8`,
   `hash_algorithm: u8`.
8. Per chunk, ascending `sequence`: `blake3(manifest_bytes): [u8; 32]`.

```
header_sig = Ed25519_sign( issuer.signing,
    b"SEALEDGE_ENVELOPE_V3_HEADER\0" || header_preimage_bytes )
```

### Chain / transition interaction

- `signature_continuity_screen` compares Ed25519 identity keys
  (`current.issuer() == prev.beneficiary_id()`); public path, never legacy.
- `verify_receipt_chain_with_keys` unseals with beneficiary **KA** secrets;
  the party-authenticity check compares the receipt's Ed25519 parties against
  the envelope's authenticated `beneficiary_id_bytes`/issuer.
- Mixed v2→v3 chains: `AnyEnvelope::{V3(Envelope), V2(LegacyEnvelopeV2)}`;
  V2 accepted only through the explicit `AllowLegacyV2` policy token (the
  approved transition policy, unchanged). `hash()` dispatches per variant so
  hash-links stay correct across the version boundary; the v2 struct's bincode
  field order is unchanged so existing v2 hash-links still match.
- **Per-hop beneficiary keys**: a v2 hop unseals with an Ed25519 `SigningKey`;
  a v3 hop unseals with an X25519 `StaticSecret`. `verify_receipt_chain_with_keys`
  therefore takes a per-envelope key enum, not one key slice:

  ```rust
  pub enum BeneficiaryKey<'a> {
      Legacy(&'a SigningKey),   // v2 hop
      Ka(&'a StaticSecret),     // v3 hop
  }
  ```

  A V2 hop in the chain without `AllowLegacyV2` is an error;
  `signature_continuity_screen` returns `false` if **any** hop is V2 — the
  public screen never touches the legacy path (calling legacy `verify()`
  there would re-open the malleable-beneficiary screen the policy forbids).
- **Version dispatch keys on `version`, never try-both.** `version` is the
  first bincode field today, so `AnyEnvelope::from_bincode` reads byte 0:
  `3` → v3, `2` → v2, anything else fails. JSON dispatches the same way —
  parse, read the `version` field, then deserialize into the matching
  variant — and each variant validates its own `version` (3 / 2) during
  deserialization and fails otherwise. New v3 fields carry **no serde
  defaults** so a v2-shaped document cannot parse as v3. Untagged
  try-both is explicitly rejected: it can succeed on the wrong struct and
  never try the other one.

### Known residual: ciphertext not in the preimage (documented, accepted)

Preimage row 13 binds each chunk's **manifest** hash (`blake3(SignedManifest.manifest)`,
the bytes the per-chunk signature covers) — not the ciphertext. Two same-size
chunks sealed in the same second have identical manifests, so a ciphertext
swapped between same-issuer envelopes is invisible to the public `verify()`.
This is corruption-only, never forgery: each envelope derives its key from its
own random `hkdf_salt`, so the spliced ciphertext always fails the
beneficiary's AEAD gate at unseal. The public attestation therefore asserts
issuer authenticity of the header and chunk manifests; content authenticity
remains the key-holder's AEAD check (same split as v2, now with the header
itself authenticated). Binding ciphertexts into the preimage would change the
frozen layout and is future work if the public attestation ever needs to stand
without a key holder.

### Known residual: the (id, ka) bundle assertion (documented, accepted)

`BeneficiaryKeys.id` and `.ka` are one beneficiary's pair, taken from their
device bundle (SEALEDGE-KEY-V2 `.pub` carries both lines). The `header_sig`
binds the pair **the issuer asserted** — it does not derive one key from the
other, so a malicious issuer could pair Bob's Ed25519 identity with Mallory's
X25519 KA key: a receipt that names Bob but decrypts to Mallory. This is the
issuer-assertion model, same trust level as v2 (where the beneficiary key was
likewise issuer-asserted). Closing it needs a binding between identity and KA
keys (certificate/attestation), which is future work outside this design.
`assign_receipt` still checks the assigner's Ed25519 identity against
`beneficiary_id` and unseals with the KA secret, so a chain cannot be
hijacked via the KA slot alone.

### Acceptance (added to the list below)

- **Key separation**: no code path in the envelope layer converts Ed25519
  material to X25519; sealing with an Ed25519 key alone is a type error.
- A v3 envelope whose `sender_ka_bytes` or `beneficiary_ka_bytes` is altered
  post-seal fails `verify()` (both are in the preimage).
- Unsealing with an Ed25519 signing key is impossible by type (the parameter
  is the X25519 KA secret).

## Goal

A public verifier (no decryption keys) detects any tampering with envelope-level
metadata — starting with `beneficiary_key_bytes` — via `Envelope::verify()` alone.

## Solution: issuer signature over a frozen header preimage (Option A)

Add a top-level Ed25519 `header_sig` by the issuer over a **frozen preimage
structure**, checked in `verify()`. (Considered and rejected: folding fields into
the per-chunk AAD — only detectable on decrypt, fails the public-verifier goal; and
the scanner's ZKP suggestion — overkill.)

### A1. Signature domain separation (mandatory)

Chunk signatures today are raw `sign(blake3(manifest_bytes))` with **no prefix**,
and `auth.rs` signs unrelated payloads (cert_data, session_data, challenges) with
the same Ed25519 key class. A bare `sign(blake3(canonical_header))` would share a
signature shape with those — cross-object confusion becomes a layout coincidence
away from exploitable. **`header_sig` MUST sign a domain-separated preimage:**

```
header_sig = Ed25519_sign( issuer_sk,
    b"SEALEDGE_ENVELOPE_V3_HEADER\0" || header_preimage_bytes )
```

The prefix is normative and fixed. (Follow-up, out of scope here: retrofitting
domain-separation prefixes onto chunk and auth signatures.)

### A2. Frozen header preimage (byte-exact, normative)

Do **not** sign an ad-hoc "canonical serialization." Define a dedicated, frozen
`EnvelopeHeaderV3` preimage with a fixed field list, fixed order, and fixed
encoding. The two WASM verifiers (sealedge-wasm, sealedge-seal-wasm) reimplement
this independently — **correction: no WASM crate verifies `Envelope`s today
(the wasm crates verify `.seal` archives; an earlier draft assumed otherwise)** —
but the preimage must still be byte-exact and covered by golden vectors so any
future reimplementation (WASM or third-party) can be validated against the Rust
implementation byte-for-byte.

**SUPERSEDED by Amendment 1's field list below** — this list predates key
separation and omits `sender_ka_bytes`/`beneficiary_ka_bytes`; do not implement
from it. It is kept for history only.

Ship golden test vectors (known keys/salt/metadata → known `header_sig`) so any
future reimplementation can be validated against the Rust implementation
byte-for-byte.

### A2-bis. Preimage byte layout (normative, per review)

The preimage is **hand-constructed with explicit little-endian stores**, not
`bincode::serialize` of a struct: bincode writes an 8-byte length prefix for
`Vec`/sequence fields, which would leak into the signed bytes and re-open
canonicalization questions. Every field below is written raw, in this order:

| # | Field | Encoding |
|---|---|---|
| 1 | `version` | 1 byte, value 3 |
| 2 | `verifying_key_bytes` | 32 raw bytes |
| 3 | `sender_ka_bytes` | 32 raw bytes |
| 4 | `beneficiary_id_bytes` | 32 raw bytes |
| 5 | `beneficiary_ka_bytes` | 32 raw bytes |
| 6 | `hkdf_salt` | 32 raw bytes |
| 7 | `metadata.created_at` | u64 little-endian, 8 bytes |
| 8 | `metadata.payload_size` | u64 little-endian, 8 bytes |
| 9 | `metadata.chunk_count` | u32 little-endian, 4 bytes |
| 10 | `metadata.aead_algorithm` | 1 byte |
| 11 | `metadata.signature_algorithm` | 1 byte |
| 12 | `metadata.hash_algorithm` | 1 byte |
| 13 | chunk hashes | exactly `chunk_count` × 32 raw bytes, ascending `sequence`, **no length prefix** |

Constraints enforced before signing (and re-checked in `verify()`):

- The chunk sequence must be gap-free `0..chunk_count-1` (the existing
  `verify_chunk_sequence` check); `chunks.len() == metadata.chunk_count`.
- Each chunk hash is `blake3(SignedManifest.manifest)` — the **inner** manifest
  bytes the chunk signature already covers (what `verify_chunk_signature`
  hashes) — NOT the outer `NetworkChunk.manifest` blob (which is the
  bincode-serialized `SignedManifest` wrapper).

### A3. Version dispatch must be built from scratch, and version must be bound

`version` is **write-only today**: `seal()` sets `version: 2` (envelope.rs:186) and
nothing in `verify()`/`unseal()` ever reads it — only tests assert on it
(envelope.rs:718/751/773/787). So:

- **(a) Build real version dispatch.** With bincode's flat sequential layout you
  cannot peek `version` mid-struct, so introduce a version-tagged enum or a custom
  `Deserialize` that reads the leading `version` byte and dispatches. Plan this now;
  it does not exist.
- **(b) Bind `version` in the signed preimage** (field 1 above). Otherwise a v3
  envelope can be re-labeled v2 to bypass the `header_sig` check.

## Compatibility (amended — old binaries are silently unsafe under JSON)

Because old binaries never check `version`, behavior on a v3 envelope diverges by
codec:

- **bincode:** the extra `header_sig` field fails deserialization → **fail-closed
  (fine).**
- **serde_json** (this codebase uses it — a test asserts `"version":2` in JSON
  output): the unknown `header_sig` field is **silently ignored**, so an old binary
  "verifies" a v3 envelope with the new security property **absent**.

Therefore:

- **Ship a "reject unknown versions" gate in a v2 patch release *before or with*
  v3.** `verify()`/`unseal()` must read `version` and refuse anything they don't
  understand, closing the JSON silent-accept path on already-deployed binaries.
  **DONE** — shipped ahead of v3: `Envelope::verify` returns `false` and
  `Envelope::unseal` errors for any `version != ENVELOPE_VERSION_V2` (envelope.rs).
- **Document the JSON-vs-bincode divergence** for integrators.
- `seal()` emits v3; `verify()` requires a valid `header_sig` for v3. **Reject v2 in
  `verify()` by default**, with an explicit, non-public legacy opt-in (see below).
  No auto-migration of existing archives (re-seal to upgrade).

## P1a interaction & transition policy (mixed v2→v3 chains)

`verify_receipt_chain_with_keys` recomputes `prev.hash()` over whole envelopes, so a
mixed v2→v3 chain verifies correctly on the hash-link math. But "reject v2 in
`verify()` by default" means the keyed verifier would refuse legacy v2 predecessors
unless it explicitly opts into a legacy read path. Pin this:

- **Keyed receipt verification (`verify_receipt_chain_with_keys`):** MAY use the
  legacy opt-in to accept v2 predecessors, with the documented caveat that v2
  metadata is unauthenticated (the hash-link still binds the predecessor's bytes).
- **Public `signature_continuity_screen` and bare `Envelope::verify()`:** MUST NEVER use
  the legacy opt-in.
- **Opt-in shape:** a distinct, explicit parameter/type (e.g. an
  `AllowLegacyV2`/`VerifyPolicy` argument), **not** a mutable global or default, and
  scoped/named so it cannot leak into public verification paths by accident. It must
  be impossible to reach the legacy path without naming it at the call site.

## Blast radius

`envelope.rs` (struct + `version` dispatch + `seal`/`verify` + `header_sig`),
`format.rs` (only if AAD is also touched — not required by Option A), golden-vector
fixtures, the v2-patch "reject unknown versions" gate, and
receipts docs. The archive `.seal` format (separate, `trst_version` 0.2.0) is
unaffected — this is the `Envelope` format used by the receipts/attestation layer;
no CLI/platform consumer of receipts exists today.

## Non-goals

- No double-spend resistance / ledger (the receipts module is deliberately
  ledgerless).
- No ZKP.
- Retrofitting domain separation onto chunk/auth signatures (worth doing, tracked
  in `docs/designs/signature-domain-separation.md`).

## Acceptance

- A public verifier rejects a v3 envelope whose `beneficiary_key_bytes` (or any
  covered header field, incl. a downgraded `version`) was altered post-seal.
- Cross-object confusion test: a chunk-manifest signature or an `auth.rs` signature
  is not accepted as a `header_sig` (domain-separation prefix enforced).
- **Same-issuer chunk-splice test:** given two v3 envelopes sealed by the *same*
  issuer key (so per-chunk signatures remain individually valid after moving), a
  verifier rejects an envelope whose chunk set is spliced from the other — chunks
  reordered, added, dropped, or swapped in. `header_sig` covers the ordered
  `blake3(manifest_bytes)` of every chunk in ascending `sequence` (preimage row 13), so any
  such edit changes the preimage and invalidates `header_sig`. This is the case the
  per-chunk signatures alone cannot catch (they say each chunk is authentic, not that
  *this* set in *this* order is the sealed set).
- Deployed-binary safety: a pre-v3 binary with the v2 "reject unknown versions" gate
  refuses a v3 envelope under both bincode and serde_json (no silent accept).
  **(Gate shipped ahead of v3** — `Envelope::verify`/`unseal` reject any
  `version != 2`, envelope.rs; see `ENVELOPE_VERSION_V2`. The serde_json divergence
  this closes is the reason it landed early.)
- Golden vectors for `header_sig` pass in Rust (and pin the preimage for any future reimplementation).
- Round-trip + existing golden vectors pass for v3.
