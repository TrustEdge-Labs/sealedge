//
// Copyright (c) 2025 TRUSTEDGE LABS LLC
// This source code is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Project: sealedge — Privacy and trust at the edge.
//

//! High-level Envelope API - The "steering wheel" for Sealedge cryptography
//!
//! This module provides a clean, simple interface over the complex NetworkChunk/Record system.
//! Think of it as the driver interface that hides the engine complexity.
//!
//! Format: **v3** — signing/DH key separation (M2) plus an issuer signature
//! over a frozen header preimage (cyberscan #1 / P1b), so a public verifier
//! detects any tampering with envelope-level metadata, including the
//! beneficiary. See `docs/designs/envelope-v3-authenticated-metadata.md`.
//!
//! v2 envelopes remain readable through the frozen, read-only
//! [`crate::envelope_legacy::LegacyEnvelopeV2`] — reachable only via the
//! explicit [`AllowLegacyV2`] policy token.

use crate::format::{build_aad, AeadAlgorithm, HashAlgorithm, SignatureAlgorithm, SignedManifest};
use crate::{NetworkChunk, NONCE_LEN};
use anyhow::{Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

// rand_core 0.10's infallible `Rng` trait provides `fill_bytes` on `os_rng()`.
use rand_core::Rng as _;

/// The chunk size to use when breaking up large payloads
const DEFAULT_CHUNK_SIZE: usize = 64 * 1024; // 64KB chunks

/// Maximum chunk index that fits in the 3-byte nonce field (2^24 - 1).
const MAX_CHUNK_INDEX: u64 = 16_777_215;

/// The envelope format version this module seals and verifies.
const ENVELOPE_VERSION_V3: u8 = 3;

/// Domain-separation prefix for the v3 header signature (normative, frozen).
///
/// Chunk signatures sign a bare `blake3(manifest_bytes)` and `auth.rs` signs
/// unrelated payloads with the same Ed25519 key class; a bare
/// `sign(blake3(header))` would share a signature shape with those. The
/// prefix makes cross-object use of a signature a parse failure, not a
/// layout coincidence.
const HEADER_SIG_DOMAIN: &[u8] = b"SEALEDGE_ENVELOPE_V3_HEADER\0";

/// HKDF info string binding v3 key derivation to its context (normative).
const HKDF_INFO_V3: &[u8] = b"SEALEDGE_ENVELOPE_V3";

/// One party's keys for v3 sealing: Ed25519 for identity/signatures,
/// X25519 for key agreement. Grouped so the two same-typed X25519 publics
/// (sender vs beneficiary) cannot be swapped at a call site.
pub struct IssuerKeys<'a> {
    /// Ed25519 signing key: identity, chunk signatures, and `header_sig`.
    pub signing: &'a SigningKey,
    /// X25519 key-agreement secret (independent of `signing`).
    pub ka: &'a x25519_dalek::StaticSecret,
}

/// The beneficiary's keys, as asserted by the issuer (see the design doc's
/// "bundle assertion" residual: the signature binds the pair the issuer
/// asserted; it does not derive one from the other).
pub struct BeneficiaryKeys<'a> {
    /// Ed25519 identity public key (business layer / continuity checks).
    pub id: &'a VerifyingKey,
    /// X25519 key-agreement public key (envelope confidentiality).
    pub ka: &'a x25519_dalek::PublicKey,
}

/// A high-level envelope that wraps and secures arbitrary payloads
///
/// This is the "steering wheel" - a simple interface that hides the complexity
/// of NetworkChunks, Records, manifests, and cryptographic operations.
///
/// Format: v3 — key separation (native X25519 DH; the signing key never
/// participates in key derivation) plus `header_sig`, an issuer signature
/// over a frozen preimage covering every envelope-level header field.
#[derive(Serialize, Debug, Clone)]
pub struct Envelope {
    /// Envelope format version (always 3).
    version: u8,
    /// Per-envelope random HKDF salt (32 bytes).
    hkdf_salt: [u8; 32],
    /// The collection of encrypted chunks that make up this envelope
    chunks: Vec<NetworkChunk>,
    /// The issuer's Ed25519 public key (signatures only in v3) - stored as bytes
    verifying_key_bytes: [u8; 32],
    /// The issuer's X25519 key-agreement public key - stored as bytes
    sender_ka_bytes: [u8; 32],
    /// The beneficiary's Ed25519 identity public key - stored as bytes
    beneficiary_id_bytes: [u8; 32],
    /// The beneficiary's X25519 key-agreement public key - stored as bytes
    beneficiary_ka_bytes: [u8; 32],
    /// Metadata about the envelope
    metadata: EnvelopeMetadata,
    /// Issuer's Ed25519 signature over `HEADER_SIG_DOMAIN || header_preimage()`
    /// (64 bytes; a Vec on the wire because serde caps derived array impls at 32).
    header_sig: Vec<u8>,
}

/// Metadata associated with an envelope
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EnvelopeMetadata {
    /// Timestamp when the envelope was created
    pub created_at: u64,
    /// Total size of the original payload in bytes
    pub payload_size: u64,
    /// Number of chunks in this envelope
    pub chunk_count: u32,
    /// Algorithm used for encryption
    pub aead_algorithm: u8, // Using u8 for serialization simplicity
    /// Algorithm used for signatures
    pub signature_algorithm: u8,
    /// Algorithm used for hashing
    pub hash_algorithm: u8,
}

/// Private wire-shape twin of [`Envelope`] used to deserialize before the
/// version check (new fields carry no serde defaults, so a v2-shaped document
/// cannot parse as v3).
#[derive(Deserialize, Debug, Clone)]
struct EnvelopeWire {
    version: u8,
    hkdf_salt: [u8; 32],
    chunks: Vec<NetworkChunk>,
    verifying_key_bytes: [u8; 32],
    sender_ka_bytes: [u8; 32],
    beneficiary_id_bytes: [u8; 32],
    beneficiary_ka_bytes: [u8; 32],
    metadata: EnvelopeMetadata,
    header_sig: Vec<u8>,
}

impl From<EnvelopeWire> for Envelope {
    fn from(w: EnvelopeWire) -> Self {
        // Field-for-field; `version` is validated by the Deserialize impl.
        // (`header_sig` stays a Vec here; `verify_header_sig` rejects any
        // length other than 64 before use.)
        Self {
            version: w.version,
            hkdf_salt: w.hkdf_salt,
            chunks: w.chunks,
            verifying_key_bytes: w.verifying_key_bytes,
            sender_ka_bytes: w.sender_ka_bytes,
            beneficiary_id_bytes: w.beneficiary_id_bytes,
            beneficiary_ka_bytes: w.beneficiary_ka_bytes,
            metadata: w.metadata,
            header_sig: w.header_sig,
        }
    }
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = EnvelopeWire::deserialize(deserializer)?;
        if wire.version != ENVELOPE_VERSION_V3 {
            return Err(serde::de::Error::custom(format!(
                "unsupported envelope version {} (this variant is v{})",
                wire.version, ENVELOPE_VERSION_V3
            )));
        }
        Ok(wire.into())
    }
}

/// Explicit, call-site-named policy token for accepting v2 envelopes.
///
/// A zero-sized marker: passing it (or not) is the only way to reach the
/// legacy read path, and it cannot leak into public verification by
/// accident — the public screen has no parameter for it.
pub struct AllowLegacyV2;

/// A beneficiary decryption key for a chain hop: v2 hops unseal with the
/// Ed25519 signing key (the v2 conversion), v3 hops with the X25519
/// key-agreement secret. The variant names the hop kind at the call site.
#[derive(Clone, Copy)]
pub enum BeneficiaryKey<'a> {
    /// v2 hop: the beneficiary's Ed25519 signing key.
    Legacy(&'a SigningKey),
    /// v3 hop: the beneficiary's X25519 key-agreement secret.
    Ka(&'a x25519_dalek::StaticSecret),
}

/// A version-dispatched envelope: v3 by default, v2 only via [`AllowLegacyV2`].
///
/// Dispatch keys on the `version` value (never try-both): `from_bincode`
/// reads byte 0; the serde impl reads the `version` field of the parsed
/// document. Each variant validates its own version during deserialization.
#[derive(Debug, Clone)]
pub enum AnyEnvelope {
    /// Current format: key separation + authenticated header.
    V3(Envelope),
    /// Legacy v2 (frozen, read-only; requires [`AllowLegacyV2`] to accept).
    V2(crate::envelope_legacy::LegacyEnvelopeV2),
}

impl<'de> Deserialize<'de> for AnyEnvelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // JSON (and other self-describing formats): parse to a value, read
        // `version`, then deserialize into the matching variant. Each variant
        // re-validates its version, so a `version` tampered post-dispatch
        // still fails inside the variant.
        let value = serde_json::Value::deserialize(deserializer)?;
        let version = value
            .get("version")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| serde::de::Error::custom("envelope is missing a numeric `version`"))?;
        match version {
            ENVELOPE_VERSION_V3_U64 => Ok(AnyEnvelope::V3(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            ENVELOPE_VERSION_V2_U64 => Ok(AnyEnvelope::V2(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            other => Err(serde::de::Error::custom(format!(
                "unsupported envelope version {other}"
            ))),
        }
    }
}

/// u64/u8 spellings of the version constants for the dispatchers.
const ENVELOPE_VERSION_V3_U64: u64 = ENVELOPE_VERSION_V3 as u64;
const ENVELOPE_VERSION_V2_U64: u64 = 2;
const ENVELOPE_VERSION_V2_BYTE: u8 = 2;

impl AnyEnvelope {
    /// Bincode dispatch on the leading version byte: `3` → v3, `2` → v2,
    /// anything else fails. Both variants re-validate their own version.
    pub fn from_bincode(bytes: &[u8]) -> Result<Self> {
        let version = *bytes
            .first()
            .ok_or_else(|| anyhow::anyhow!("empty envelope buffer"))?;
        match version {
            ENVELOPE_VERSION_V3 => Ok(AnyEnvelope::V3(
                bincode::deserialize(bytes).context("v3 envelope deserialization failed")?,
            )),
            ENVELOPE_VERSION_V2_BYTE => Ok(AnyEnvelope::V2(
                bincode::deserialize(bytes).context("v2 envelope deserialization failed")?,
            )),
            other => Err(anyhow::anyhow!(
                "unsupported envelope version {other} (understood: 2, 3)"
            )),
        }
    }

    /// Strict verification: v3 only. A v2 envelope returns `false` — the
    /// public screen never touches the legacy path.
    pub fn verify(&self) -> bool {
        match self {
            AnyEnvelope::V3(e) => e.verify(),
            AnyEnvelope::V2(_) => false,
        }
    }

    /// Legacy-accepting verification: names [`AllowLegacyV2`] at the call
    /// site. A v2 envelope here still has v2's unauthenticated-header caveat.
    pub fn verify_allowing_legacy(&self, _policy: AllowLegacyV2) -> bool {
        match self {
            AnyEnvelope::V3(e) => e.verify(),
            AnyEnvelope::V2(e) => e.verify(),
        }
    }

    /// Strict unseal: v3 only, with the beneficiary's X25519 KA secret.
    pub fn unseal(&self, key: BeneficiaryKey<'_>) -> Result<Vec<u8>> {
        match (self, key) {
            (AnyEnvelope::V3(e), BeneficiaryKey::Ka(ka)) => e.unseal(ka),
            (AnyEnvelope::V2(_), _) => Err(anyhow::anyhow!(
                "strict unseal refuses v2 envelopes; pass AllowLegacyV2 to read legacy data"
            )),
            (AnyEnvelope::V3(_), BeneficiaryKey::Legacy(_)) => Err(anyhow::anyhow!(
                "v3 envelopes unseal with the beneficiary's X25519 key-agreement secret"
            )),
        }
    }

    /// Legacy-accepting unseal: a v2 hop unseals with the Ed25519 signing
    /// key, a v3 hop with the X25519 KA secret. Any other pairing is an error.
    pub fn unseal_allowing_legacy(
        &self,
        key: BeneficiaryKey<'_>,
        _policy: AllowLegacyV2,
    ) -> Result<Vec<u8>> {
        match (self, key) {
            (AnyEnvelope::V3(e), BeneficiaryKey::Ka(ka)) => e.unseal(ka),
            (AnyEnvelope::V2(e), BeneficiaryKey::Legacy(sk)) => e.unseal(sk),
            (AnyEnvelope::V3(_), BeneficiaryKey::Legacy(_)) => Err(anyhow::anyhow!(
                "v3 envelopes unseal with the beneficiary's X25519 key-agreement secret"
            )),
            (AnyEnvelope::V2(_), BeneficiaryKey::Ka(_)) => Err(anyhow::anyhow!(
                "v2 envelopes unseal with the beneficiary's Ed25519 signing key"
            )),
        }
    }

    /// Whole-envelope hash for chaining. Dispatches per variant so
    /// hash-links stay correct across the v2→v3 version boundary; the v2
    /// layout is frozen, so existing recorded hashes still match.
    pub fn hash(&self) -> Result<[u8; 32]> {
        match self {
            AnyEnvelope::V3(e) => e.hash(),
            AnyEnvelope::V2(e) => e.hash(),
        }
    }

    /// The beneficiary's Ed25519 identity key (continuity screening).
    pub fn beneficiary_id(&self) -> Result<VerifyingKey> {
        match self {
            AnyEnvelope::V3(e) => e.beneficiary_id(),
            AnyEnvelope::V2(e) => e.beneficiary(),
        }
    }

    /// The issuer's Ed25519 verifying key.
    pub fn issuer(&self) -> Result<VerifyingKey> {
        match self {
            AnyEnvelope::V3(e) => e.issuer(),
            AnyEnvelope::V2(e) => e.issuer(),
        }
    }
}

/// Derive shared encryption key material via native X25519 ECDH and HKDF-SHA256.
///
/// v3 key separation: both inputs are dedicated X25519 keys. The issuer's
/// Ed25519 signing key never participates in key derivation (v2 converted it
/// via `to_scalar_bytes()` — see `envelope_legacy.rs`, preserved verbatim
/// for reading old envelopes).
///
/// The raw ECDH shared secret is fed as IKM into HKDF-Extract (RFC 5869), then
/// HKDF-Expand derives 40 bytes of output key material:
///   - bytes 0..32 → AES-256-GCM encryption key
///   - bytes 32..40 → 8-byte nonce prefix for deterministic per-chunk nonces
fn derive_shared_encryption_key_v3(
    sender_ka: &x25519_dalek::StaticSecret,
    beneficiary_ka: &x25519_dalek::PublicKey,
    salt: &[u8; 32],
) -> Result<([u8; 32], [u8; 8])> {
    let shared_secret = sender_ka.diffie_hellman(beneficiary_ka);

    // Reject low-order points (all-zero shared secret = contributory behavior failure)
    if shared_secret.as_bytes().iter().all(|&b| b == 0) {
        return Err(anyhow::anyhow!("ECDH produced zero shared secret"));
    }

    let hkdf = Hkdf::<Sha256>::new(Some(salt), shared_secret.as_bytes());

    // HKDF-Expand: 40 bytes of OKM with the v3 domain separation.
    // Layout: bytes 0..32 = AES-256-GCM key, bytes 32..40 = 8-byte nonce prefix.
    let mut okm = [0u8; 40];
    hkdf.expand(HKDF_INFO_V3, &mut okm)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;

    let mut encryption_key = [0u8; 32];
    let mut nonce_prefix = [0u8; 8];
    encryption_key.copy_from_slice(&okm[0..32]);
    nonce_prefix.copy_from_slice(&okm[32..40]);

    okm.zeroize();

    Ok((encryption_key, nonce_prefix))
}

impl Envelope {
    /// Seal a payload into a secure envelope (the "gas pedal")
    ///
    /// This is the main entry point for securing data. It takes raw bytes
    /// and returns a cryptographically secure v3 envelope.
    ///
    /// v3 seal flow:
    ///   1. Generate a random 32-byte `hkdf_salt` once for the entire envelope.
    ///   2. Derive `(encryption_key, nonce_prefix)` via native X25519 ECDH
    ///      between the issuer's and beneficiary's key-agreement keys.
    ///   3. Encrypt each chunk with the shared key and a deterministic counter
    ///      nonce: `nonce = nonce_prefix[0..8] || chunk_index[1..4] (BE) || last_flag`
    ///   4. Sign the frozen header preimage (all envelope-level fields plus the
    ///      ordered chunk manifest hashes) with the issuer's Ed25519 key.
    ///   5. Zeroize the encryption key after the chunk loop.
    pub fn seal(
        payload: &[u8],
        issuer: IssuerKeys<'_>,
        beneficiary: BeneficiaryKeys<'_>,
    ) -> Result<Self> {
        let signing_key = issuer.signing;

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("Failed to get current timestamp")?
            .as_secs();

        // Calculate how many chunks we'll need
        let chunk_count = payload.len().div_ceil(DEFAULT_CHUNK_SIZE) as u32;

        let metadata = EnvelopeMetadata {
            created_at: timestamp,
            payload_size: payload.len() as u64,
            chunk_count,
            aead_algorithm: AeadAlgorithm::Aes256Gcm as u8,
            signature_algorithm: SignatureAlgorithm::Ed25519 as u8,
            hash_algorithm: HashAlgorithm::Blake3 as u8,
        };

        // Generate per-envelope random HKDF salt once
        let mut hkdf_salt = [0u8; 32];
        crate::crypto::os_rng().fill_bytes(&mut hkdf_salt);

        // Derive key material once for the entire envelope (v3 path: native X25519)
        let (mut encryption_key, nonce_prefix) =
            derive_shared_encryption_key_v3(issuer.ka, beneficiary.ka, &hkdf_salt)?;

        // Chunk count for last-chunk detection
        let total_chunks = payload.chunks(DEFAULT_CHUNK_SIZE).count();

        // Break the payload into chunks and encrypt each one
        let mut chunks = Vec::new();
        for (i, chunk_data) in payload.chunks(DEFAULT_CHUNK_SIZE).enumerate() {
            let is_last = i == total_chunks - 1;
            let chunk = Self::create_encrypted_chunk(
                i as u64,
                chunk_data,
                signing_key,
                &encryption_key,
                &nonce_prefix,
                is_last,
                &metadata,
            )?;
            chunks.push(chunk);
        }

        // Zeroize the envelope-level encryption key after all chunks are sealed
        encryption_key.zeroize();

        let verifying_key_bytes = signing_key.verifying_key().to_bytes();
        let sender_ka_bytes = x25519_dalek::PublicKey::from(issuer.ka).to_bytes();
        let beneficiary_id_bytes = beneficiary.id.to_bytes();
        let beneficiary_ka_bytes = beneficiary.ka.to_bytes();

        // Build the frozen header preimage and sign it (A1/A2-bis).
        let mut preimage = Self::build_header_preimage(
            &verifying_key_bytes,
            &sender_ka_bytes,
            &beneficiary_id_bytes,
            &beneficiary_ka_bytes,
            &hkdf_salt,
            &metadata,
            &chunks,
        )?;
        let mut signed_payload = HEADER_SIG_DOMAIN.to_vec();
        signed_payload.append(&mut preimage);
        let header_sig = signing_key.sign(&signed_payload).to_bytes().to_vec();

        Ok(Envelope {
            version: ENVELOPE_VERSION_V3,
            hkdf_salt,
            chunks,
            verifying_key_bytes,
            sender_ka_bytes,
            beneficiary_id_bytes,
            beneficiary_ka_bytes,
            metadata,
            header_sig,
        })
    }

    /// Build the frozen v3 header preimage (A2-bis, normative).
    ///
    /// Hand-constructed with explicit little-endian stores — NOT
    /// `bincode::serialize` of a struct (bincode writes an 8-byte length
    /// prefix for sequences, which would leak into the signed bytes):
    ///
    /// | # | field | bytes |
    /// |---|---|---|
    /// | 1 | version | 1 |
    /// | 2 | verifying_key_bytes | 32 |
    /// | 3 | sender_ka_bytes | 32 |
    /// | 4 | beneficiary_id_bytes | 32 |
    /// | 5 | beneficiary_ka_bytes | 32 |
    /// | 6 | hkdf_salt | 32 |
    /// | 7 | metadata.created_at | 8 (LE) |
    /// | 8 | metadata.payload_size | 8 (LE) |
    /// | 9 | metadata.chunk_count | 4 (LE) |
    /// | 10 | metadata.aead_algorithm | 1 |
    /// | 11 | metadata.signature_algorithm | 1 |
    /// | 12 | metadata.hash_algorithm | 1 |
    /// | 13 | chunk hashes | chunk_count × 32, ascending sequence, no length prefix |
    ///
    /// Each chunk hash is `blake3(SignedManifest.manifest)` — the inner
    /// manifest bytes the chunk signature already covers — NOT the outer
    /// `NetworkChunk.manifest` blob.
    fn build_header_preimage(
        verifying_key_bytes: &[u8; 32],
        sender_ka_bytes: &[u8; 32],
        beneficiary_id_bytes: &[u8; 32],
        beneficiary_ka_bytes: &[u8; 32],
        hkdf_salt: &[u8; 32],
        metadata: &EnvelopeMetadata,
        chunks: &[NetworkChunk],
    ) -> Result<Vec<u8>> {
        // The chunk set must be gap-free 0..chunk_count-1 and match the
        // declared count before we sign it (re-checked in verify()).
        if chunks.len() != metadata.chunk_count as usize {
            return Err(anyhow::anyhow!(
                "chunk set ({}) does not match declared chunk_count ({})",
                chunks.len(),
                metadata.chunk_count
            ));
        }
        let mut sequences: Vec<u64> = chunks.iter().map(|c| c.sequence).collect();
        sequences.sort_unstable();
        for (expected, actual) in (0..metadata.chunk_count as u64).zip(&sequences) {
            if expected != *actual {
                return Err(anyhow::anyhow!(
                    "chunk sequence gap: expected {expected}, got {actual}"
                ));
            }
        }

        let mut sorted_chunks: Vec<&NetworkChunk> = chunks.iter().collect();
        sorted_chunks.sort_by_key(|c| c.sequence);

        let mut preimage = Vec::with_capacity(1 + 32 * 5 + 8 + 8 + 4 + 3 + 32 * chunks.len());
        preimage.push(ENVELOPE_VERSION_V3);
        preimage.extend_from_slice(verifying_key_bytes);
        preimage.extend_from_slice(sender_ka_bytes);
        preimage.extend_from_slice(beneficiary_id_bytes);
        preimage.extend_from_slice(beneficiary_ka_bytes);
        preimage.extend_from_slice(hkdf_salt);
        preimage.extend_from_slice(&metadata.created_at.to_le_bytes());
        preimage.extend_from_slice(&metadata.payload_size.to_le_bytes());
        preimage.extend_from_slice(&metadata.chunk_count.to_le_bytes());
        preimage.push(metadata.aead_algorithm);
        preimage.push(metadata.signature_algorithm);
        preimage.push(metadata.hash_algorithm);
        for chunk in sorted_chunks {
            let signed_manifest: SignedManifest = bincode::deserialize(&chunk.manifest)
                .context("failed to deserialize chunk manifest for preimage")?;
            let manifest_hash = blake3::hash(&signed_manifest.manifest);
            preimage.extend_from_slice(manifest_hash.as_bytes());
        }
        Ok(preimage)
    }

    /// The frozen preimage bytes for THIS envelope (golden-vector seam:
    /// deterministic given the header fields and chunk set).
    pub fn header_preimage(&self) -> Result<Vec<u8>> {
        Self::build_header_preimage(
            &self.verifying_key_bytes,
            &self.sender_ka_bytes,
            &self.beneficiary_id_bytes,
            &self.beneficiary_ka_bytes,
            &self.hkdf_salt,
            &self.metadata,
            &self.chunks,
        )
    }

    /// Verify the envelope's cryptographic integrity (the "security check")
    ///
    /// v3: per-chunk signatures, chunk sequence, chunk-count consistency, and
    /// the issuer's `header_sig` over the frozen header preimage — so ANY
    /// tampering with envelope-level metadata (beneficiary identity or KA
    /// key, sender KA key, salt, metadata, version, or the chunk set itself)
    /// is detected by a public verifier with no decryption keys.
    pub fn verify(&self) -> bool {
        if self.version != ENVELOPE_VERSION_V3 {
            return false;
        }

        // Verify each chunk's signature
        for chunk in &self.chunks {
            if !self.verify_chunk_signature(chunk) {
                return false;
            }
        }

        // Verify chunk sequence is complete and ordered
        if !self.verify_chunk_sequence() {
            return false;
        }

        // Verify the header signature over the frozen preimage
        self.verify_header_sig()
    }

    /// Unseal the envelope to recover the original payload (the "unlock")
    ///
    /// Decrypts using the v3 path: native X25519 ECDH between the
    /// beneficiary's key-agreement secret and the envelope's
    /// `sender_ka_bytes`, single HKDF derivation, deterministic nonces.
    pub fn unseal(&self, beneficiary_ka: &x25519_dalek::StaticSecret) -> Result<Vec<u8>> {
        if self.version != ENVELOPE_VERSION_V3 {
            return Err(anyhow::anyhow!(
                "Unsupported envelope version {}: this build seals and unseals v{}",
                self.version,
                ENVELOPE_VERSION_V3
            ));
        }

        if !self.verify() {
            return Err(anyhow::anyhow!("Envelope verification failed"));
        }

        let mut sorted_chunks = self.chunks.clone();
        sorted_chunks.sort_by_key(|chunk| chunk.sequence);

        let total_chunks = sorted_chunks.len();

        let sender_ka = x25519_dalek::PublicKey::from(self.sender_ka_bytes);

        let (mut encryption_key, nonce_prefix) =
            derive_shared_encryption_key_v3(beneficiary_ka, &sender_ka, &self.hkdf_salt)?;

        let mut payload = Vec::new();
        for (i, chunk) in sorted_chunks.iter().enumerate() {
            let is_last = i == total_chunks - 1;
            let decrypted = self.decrypt_chunk(chunk, &encryption_key, &nonce_prefix, is_last)?;
            payload.extend_from_slice(&decrypted);
        }

        // Zeroize the encryption key after all chunks are decrypted
        encryption_key.zeroize();

        if payload.len() != self.metadata.payload_size as usize {
            return Err(anyhow::anyhow!(
                "Payload size mismatch: expected {}, got {}",
                self.metadata.payload_size,
                payload.len()
            ));
        }

        Ok(payload)
    }

    /// Get the hash of this envelope for chaining purposes
    pub fn hash(&self) -> Result<[u8; 32]> {
        let envelope_bytes = bincode::serialize(self)
            .map_err(|e| anyhow::anyhow!("Failed to serialize envelope for hashing: {e}"))?;
        Ok(*blake3::hash(&envelope_bytes).as_bytes())
    }

    /// The beneficiary's Ed25519 identity public key
    pub fn beneficiary_id(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_bytes(&self.beneficiary_id_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid beneficiary identity key bytes: {e}"))
    }

    /// The beneficiary's X25519 key-agreement public key
    pub fn beneficiary_ka(&self) -> Result<x25519_dalek::PublicKey> {
        Ok(x25519_dalek::PublicKey::from(self.beneficiary_ka_bytes))
    }

    /// Test-only seam: overwrite the (authenticated) beneficiary identity
    /// field WITHOUT re-signing, to prove the header signature binds it.
    #[cfg(test)]
    pub(crate) fn overwrite_beneficiary_id_for_test(&mut self, bytes: [u8; 32]) {
        self.beneficiary_id_bytes = bytes;
    }

    /// The envelope metadata
    pub fn metadata(&self) -> &EnvelopeMetadata {
        &self.metadata
    }

    /// The issuer's Ed25519 verifying key
    pub fn issuer(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_bytes(&self.verifying_key_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid issuer key bytes: {e}"))
    }

    /// The issuer's `header_sig` bytes (golden-vector accessor).
    pub fn header_sig_bytes(&self) -> &[u8] {
        &self.header_sig
    }

    // Private helper methods for the complex crypto operations

    /// Verify the issuer's header signature over the frozen preimage.
    fn verify_header_sig(&self) -> bool {
        let Ok(preimage) = self.header_preimage() else {
            return false;
        };

        let mut signed_payload = HEADER_SIG_DOMAIN.to_vec();
        signed_payload.extend_from_slice(&preimage);

        let Ok(verifying_key) = VerifyingKey::from_bytes(&self.verifying_key_bytes) else {
            return false;
        };
        if self.header_sig.len() != 64 {
            return false;
        }
        let sig_bytes: [u8; 64] = match self.header_sig.as_slice().try_into() {
            Ok(b) => b,
            Err(_) => return false,
        };
        let Ok(signature) = Signature::try_from(sig_bytes.as_slice()) else {
            return false;
        };

        verifying_key.verify(&signed_payload, &signature).is_ok()
    }

    /// Create an encrypted chunk (deterministic nonce)
    ///
    /// The encryption key and nonce prefix are derived once at seal level and passed in.
    /// Per-chunk nonce: `nonce_prefix[0..8] || chunk_index[1..4] (BE u32) || last_flag`
    #[allow(clippy::too_many_arguments)]
    fn create_encrypted_chunk(
        sequence: u64,
        chunk_data: &[u8],
        signing_key: &SigningKey,
        encryption_key: &[u8; 32],
        nonce_prefix: &[u8; 8],
        is_last_chunk: bool,
        metadata: &EnvelopeMetadata,
    ) -> Result<NetworkChunk> {
        use aes_gcm::{aead::AeadInOut, Aes256Gcm, KeyInit};

        // Guard: only 3 bytes of the u32 are used in the nonce (bytes 8..11),
        // so chunk index must fit in 24 bits.
        if sequence > MAX_CHUNK_INDEX {
            return Err(anyhow::anyhow!(
                "Chunk index exceeds maximum (16,777,215) — envelope too large for current nonce format"
            ));
        }

        // Construct deterministic 12-byte nonce:
        //   bytes 0..8  = nonce_prefix (8 bytes from HKDF output)
        //   bytes 8..11 = low 3 bytes of chunk index as BE u32
        //   byte 11     = last-chunk flag (0xFF if last, 0x00 otherwise)
        let mut nonce = [0u8; NONCE_LEN];
        nonce[0..8].copy_from_slice(nonce_prefix);
        let idx_be = (sequence as u32).to_be_bytes();
        nonce[8..11].copy_from_slice(&idx_be[1..4]); // low 3 bytes of u32 BE
        nonce[11] = if is_last_chunk { 0xFF } else { 0x00 };

        let manifest = ChunkManifest {
            sequence,
            chunk_size: chunk_data.len() as u32,
            timestamp: metadata.created_at,
            format_hint: "application/octet-stream".to_string(),
            key_derivation_salt: [0u8; 32],
            pbkdf2_iterations: 0u32,
        };

        let manifest_bytes =
            bincode::serialize(&manifest).context("Failed to serialize manifest")?;

        // Create signed manifest
        let manifest_hash = blake3::hash(&manifest_bytes);
        let manifest_signature = signing_key.sign(manifest_hash.as_bytes());

        let signed_manifest = SignedManifest {
            manifest: manifest_bytes,
            sig: manifest_signature.to_bytes().to_vec(),
            pubkey: signing_key.verifying_key().to_bytes().to_vec(),
        };

        // Create AAD for authenticated encryption
        let header_hash = blake3::hash(b"ENVELOPE_V1");
        let aad = build_aad(
            header_hash.as_bytes(),
            sequence,
            &nonce,
            manifest_hash.as_bytes(),
            chunk_data.len() as u32,
        );

        // Encrypt the chunk data using the envelope-level key
        let cipher =
            Aes256Gcm::new_from_slice(encryption_key).context("Failed to create cipher")?;

        let mut ciphertext = chunk_data.to_vec();
        let nonce_array: &[u8; 12] = nonce
            .as_slice()
            .try_into()
            .context("Nonce conversion failed")?;

        cipher
            .encrypt_in_place(nonce_array.into(), &aad, &mut ciphertext)
            .map_err(|e| anyhow::anyhow!("Encryption failed: {:?}", e))?;

        // Create the network chunk
        let signed_manifest_bytes =
            bincode::serialize(&signed_manifest).context("Failed to serialize signed manifest")?;

        Ok(NetworkChunk::new(
            sequence,
            ciphertext,
            signed_manifest_bytes,
            nonce,
        ))
    }

    /// Verify a chunk's cryptographic signature
    fn verify_chunk_signature(&self, chunk: &NetworkChunk) -> bool {
        // Deserialize the signed manifest
        let signed_manifest: SignedManifest = match bincode::deserialize(&chunk.manifest) {
            Ok(sm) => sm,
            Err(_) => return false,
        };

        // Verify the manifest signature
        let manifest_hash = blake3::hash(&signed_manifest.manifest);

        // Convert signature bytes to Signature
        let signature_bytes: [u8; 64] = match signed_manifest.sig.try_into() {
            Ok(bytes) => bytes,
            Err(_) => return false,
        };

        let signature = match Signature::try_from(signature_bytes.as_slice()) {
            Ok(sig) => sig,
            Err(_) => return false,
        };

        // Get the verifying key from the envelope (not from manifest for consistency)
        let verifying_key = match VerifyingKey::from_bytes(&self.verifying_key_bytes) {
            Ok(key) => key,
            Err(_) => return false,
        };

        verifying_key
            .verify(manifest_hash.as_bytes(), &signature)
            .is_ok()
    }

    /// Verify that all chunks are present and in sequence
    fn verify_chunk_sequence(&self) -> bool {
        if self.chunks.len() != self.metadata.chunk_count as usize {
            return false;
        }

        // Check that sequence numbers are 0..chunk_count-1
        let mut sequences: Vec<u64> = self.chunks.iter().map(|c| c.sequence).collect();
        sequences.sort();

        for (expected, actual) in (0..self.metadata.chunk_count as u64).zip(sequences.iter()) {
            if expected != *actual {
                return false;
            }
        }

        true
    }

    /// Decrypt a single chunk (HKDF-once + deterministic nonce reconstruction).
    ///
    /// The `encryption_key` and `nonce_prefix` are derived once at the envelope level and passed in.
    /// The deterministic nonce is reconstructed as:
    ///   `nonce_prefix[0..8] || chunk_index[1..4] (BE u32 low 3 bytes) || last_flag`
    fn decrypt_chunk(
        &self,
        chunk: &NetworkChunk,
        encryption_key: &[u8; 32],
        nonce_prefix: &[u8; 8],
        is_last_chunk: bool,
    ) -> Result<Vec<u8>> {
        use aes_gcm::{aead::AeadInOut, Aes256Gcm, KeyInit};

        // Deserialize the signed manifest to get chunk metadata
        let signed_manifest: SignedManifest = bincode::deserialize(&chunk.manifest)
            .context("Failed to deserialize signed manifest")?;

        let manifest: ChunkManifest = bincode::deserialize(&signed_manifest.manifest)
            .context("Failed to deserialize chunk manifest")?;

        // Guard: only 3 bytes of the u32 are used in the nonce (bytes 8..11),
        // so chunk index must fit in 24 bits.
        if manifest.sequence > MAX_CHUNK_INDEX {
            return Err(anyhow::anyhow!(
                "Chunk index exceeds maximum (16,777,215) — envelope too large for current nonce format"
            ));
        }

        // Reconstruct the deterministic 12-byte nonce (must match create_encrypted_chunk)
        let mut nonce = [0u8; NONCE_LEN];
        nonce[0..8].copy_from_slice(nonce_prefix);
        let idx_be = (manifest.sequence as u32).to_be_bytes();
        nonce[8..11].copy_from_slice(&idx_be[1..4]); // low 3 bytes of BE u32
        nonce[11] = if is_last_chunk { 0xFF } else { 0x00 };

        // Recreate the AAD used during encryption
        let header_hash = blake3::hash(b"ENVELOPE_V1");
        let manifest_hash = blake3::hash(&signed_manifest.manifest);
        let aad = build_aad(
            header_hash.as_bytes(),
            manifest.sequence,
            &nonce,
            manifest_hash.as_bytes(),
            manifest.chunk_size,
        );

        // Create the cipher and decrypt
        let cipher = Aes256Gcm::new_from_slice(encryption_key)
            .context("Failed to create cipher for decryption")?;

        let nonce_array: &[u8; 12] = nonce
            .as_slice()
            .try_into()
            .context("Nonce conversion failed")?;

        let mut plaintext = chunk.data.clone();
        cipher
            .decrypt_in_place(nonce_array.into(), &aad, &mut plaintext)
            .map_err(|e| anyhow::anyhow!("Decryption failed: {:?}", e))?;

        Ok(plaintext)
    }
}

/// Manifest for a single chunk within an envelope
#[derive(Serialize, Deserialize, Debug, Clone)]
struct ChunkManifest {
    /// Sequence number of this chunk
    sequence: u64,
    /// Size of the chunk data in bytes
    chunk_size: u32,
    /// Timestamp when this chunk was created
    timestamp: u64,
    /// MIME type hint for the data
    format_hint: String,
    /// Salt used for key derivation (32 bytes)
    key_derivation_salt: [u8; 32],
    /// Number of PBKDF2 iterations used
    pbkdf2_iterations: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::os_rng;

    /// Pinned blake3 of the golden preimage. Placeholder until first run.
    const PINNED_GOLDEN_PREIMAGE_HASH: &str =
        "dee5f8ba2eb0100975eda3f473e91939e9355ac2ab97753a8dc18a2c38991f4c";

    /// A party's full key bundle for tests: independent Ed25519 signing and
    /// X25519 key-agreement keys, mirroring SEALEDGE-KEY-V2.
    struct TestParty {
        signing: SigningKey,
        vk: ed25519_dalek::VerifyingKey,
        ka: x25519_dalek::StaticSecret,
        ka_public: x25519_dalek::PublicKey,
    }

    impl TestParty {
        fn new() -> Self {
            let signing = SigningKey::generate(&mut os_rng());
            let ka = x25519_dalek::StaticSecret::random_from_rng(&mut os_rng());
            let ka_public = x25519_dalek::PublicKey::from(&ka);
            Self {
                vk: signing.verifying_key(),
                signing,
                ka,
                ka_public,
            }
        }

        fn issuer_keys(&self) -> IssuerKeys<'_> {
            IssuerKeys {
                signing: &self.signing,
                ka: &self.ka,
            }
        }

        fn beneficiary_keys(&self) -> BeneficiaryKeys<'_> {
            BeneficiaryKeys {
                id: &self.vk,
                ka: &self.ka_public,
            }
        }
    }

    fn seal(payload: &[u8], issuer: &TestParty, beneficiary: &TestParty) -> Envelope {
        Envelope::seal(
            payload,
            issuer.issuer_keys(),
            beneficiary.beneficiary_keys(),
        )
        .expect("seal failed")
    }

    #[test]
    fn test_envelope_creation() {
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();
        let payload = b"Hello, secure world!";

        let envelope = seal(payload, &issuer, &beneficiary);

        assert_eq!(envelope.metadata.payload_size, payload.len() as u64);
        assert_eq!(envelope.metadata.chunk_count, 1);
        assert!(envelope.verify());
        assert_eq!(envelope.version, ENVELOPE_VERSION_V3);
    }

    #[test]
    fn test_v3_seal_unseal_roundtrip() {
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();
        let payload = b"This is a test payload for seal/unseal roundtrip testing";

        let envelope = seal(payload, &issuer, &beneficiary);
        assert!(envelope.verify());

        let unsealed = envelope.unseal(&beneficiary.ka).expect("unseal failed");
        assert_eq!(payload.as_ref(), unsealed.as_slice());
    }

    #[test]
    fn test_v3_large_payload_roundtrip() {
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();

        let mut large_payload = Vec::new();
        for i in 0..100_000u32 {
            large_payload.push((i % 256) as u8);
        }

        let envelope = seal(&large_payload, &issuer, &beneficiary);
        assert!(envelope.verify());
        assert!(envelope.metadata.chunk_count > 1);

        let unsealed = envelope.unseal(&beneficiary.ka).expect("unseal failed");
        assert_eq!(large_payload, unsealed);
    }

    #[test]
    fn test_v3_chunking() {
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();
        let large_payload = vec![0u8; DEFAULT_CHUNK_SIZE * 3 + 1000];

        let envelope = seal(&large_payload, &issuer, &beneficiary);
        assert_eq!(envelope.metadata.chunk_count, 4); // 3 full + 1 partial
        assert!(envelope.verify());
    }

    #[test]
    fn test_v3_wrong_key_fails() {
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();
        let wrong_party = TestParty::new();
        let payload = b"Secret message";

        let envelope = seal(payload, &issuer, &beneficiary);

        // Correct KA secret works
        assert!(envelope.unseal(&beneficiary.ka).is_ok());

        // Wrong KA secret fails (AES-GCM tag)
        assert!(envelope.unseal(&wrong_party.ka).is_err());

        // The issuer's own KA secret also fails (issuer != beneficiary)
        assert!(envelope.unseal(&issuer.ka).is_err());
    }

    #[test]
    fn test_v3_third_party_cannot_derive_key() {
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();
        let attacker = TestParty::new();
        let payload = b"confidential data";

        let envelope = seal(payload, &issuer, &beneficiary);

        assert!(
            envelope.unseal(&attacker.ka).is_err(),
            "Third party should not be able to decrypt"
        );

        let recovered = envelope.unseal(&beneficiary.ka).expect("unseal failed");
        assert_eq!(recovered.as_slice(), payload);
    }

    #[test]
    fn test_v3_hash_consistency() {
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();
        let payload = b"Test payload for hash consistency";

        let envelope1 = seal(payload, &issuer, &beneficiary);
        let envelope2 = seal(payload, &issuer, &beneficiary);

        // Different envelopes differ (random salt)
        assert_ne!(envelope1.hash().unwrap(), envelope2.hash().unwrap());

        // Same envelope hashes consistently
        assert_eq!(envelope1.hash().unwrap(), envelope1.hash().unwrap());
    }

    #[test]
    fn test_v3_json_version_field() {
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();
        let payload = b"version field serialization test";

        let envelope = seal(payload, &issuer, &beneficiary);
        assert_eq!(envelope.version, ENVELOPE_VERSION_V3);

        let json = serde_json::to_string(&envelope).expect("serialize to JSON");
        assert!(
            json.contains("\"version\":3"),
            "JSON must contain \"version\":3"
        );

        let deserialized: Envelope = serde_json::from_str(&json).expect("deserialize from JSON");
        assert_eq!(deserialized.version, ENVELOPE_VERSION_V3);
    }

    #[test]
    fn test_unknown_version_is_rejected() {
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();

        let envelope = seal(b"payload", &issuer, &beneficiary);
        assert!(envelope.verify());

        for bogus in [0u8, 1, 2, 255] {
            let mut other = envelope.clone();
            other.version = bogus;
            assert!(
                !other.verify(),
                "verify() must reject version {bogus}, not just v3"
            );
            let err = other
                .unseal(&beneficiary.ka)
                .expect_err("unseal must reject unknown version");
            assert!(
                err.to_string().contains("Unsupported envelope version"),
                "unseal error should name the version problem, got: {err}"
            );
        }
    }

    #[test]
    fn test_v2_deserialization_fails_as_v3() {
        // A v2-shaped document cannot parse as a v3 Envelope: new fields carry
        // no serde defaults (A3 fail-closed).
        let issuer = SigningKey::generate(&mut os_rng());
        let beneficiary = SigningKey::generate(&mut os_rng());
        let legacy = crate::envelope_legacy::LegacyEnvelopeV2::seal_for_test(
            b"legacy payload",
            &issuer,
            &beneficiary.verifying_key(),
        )
        .expect("legacy fixture");

        let json = serde_json::to_string(&legacy).expect("serialize legacy");
        assert!(
            serde_json::from_str::<Envelope>(&json).is_err(),
            "a v2 envelope must NOT parse as v3"
        );

        // But it dispatches correctly via AnyEnvelope (JSON version field).
        let any: AnyEnvelope = serde_json::from_str(&json).expect("AnyEnvelope dispatch");
        assert!(matches!(any, AnyEnvelope::V2(_)));
        assert!(!any.verify(), "strict verify refuses v2");
        assert!(
            any.verify_allowing_legacy(AllowLegacyV2),
            "legacy policy accepts a valid v2"
        );
    }

    // ── header_sig acceptance tests (A2-bis: every preimage field is bound) ──

    fn sealed_one_chunk() -> (Envelope, TestParty, TestParty) {
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();
        let envelope = seal(b"authenticated metadata", &issuer, &beneficiary);
        (envelope, issuer, beneficiary)
    }

    #[test]
    fn test_header_sig_binds_beneficiary_id() {
        let (envelope, _, _) = sealed_one_chunk();
        let mut tampered = envelope.clone();
        let attacker = TestParty::new();
        tampered.beneficiary_id_bytes = attacker.signing.verifying_key().to_bytes();
        assert!(
            !tampered.verify(),
            "rewriting beneficiary_id_bytes must break header_sig"
        );
    }

    #[test]
    fn test_header_sig_binds_beneficiary_ka() {
        let (envelope, _, _) = sealed_one_chunk();
        let mut tampered = envelope.clone();
        let attacker = TestParty::new();
        tampered.beneficiary_ka_bytes = attacker.ka.to_bytes();
        assert!(
            !tampered.verify(),
            "rewriting beneficiary_ka_bytes must break header_sig"
        );
    }

    #[test]
    fn test_header_sig_binds_sender_ka() {
        let (envelope, _, _) = sealed_one_chunk();
        let mut tampered = envelope.clone();
        let other = TestParty::new();
        tampered.sender_ka_bytes = other.ka.to_bytes();
        assert!(
            !tampered.verify(),
            "rewriting sender_ka_bytes must break header_sig"
        );
    }

    #[test]
    fn test_header_sig_binds_salt_metadata_and_chunk_count() {
        let (envelope, _, _) = sealed_one_chunk();

        let mut salt_tampered = envelope.clone();
        salt_tampered.hkdf_salt[0] ^= 1;
        assert!(!salt_tampered.verify(), "salt is in the preimage");

        let mut meta_tampered = envelope.clone();
        meta_tampered.metadata.payload_size += 1;
        assert!(!meta_tampered.verify(), "payload_size is in the preimage");

        let mut ts_tampered = envelope.clone();
        ts_tampered.metadata.created_at += 1;
        assert!(!ts_tampered.verify(), "created_at is in the preimage");

        let mut algo_tampered = envelope.clone();
        algo_tampered.metadata.aead_algorithm ^= 1;
        assert!(!algo_tampered.verify(), "aead_algorithm is in the preimage");

        let mut count_tampered = envelope.clone();
        count_tampered.metadata.chunk_count = 2;
        assert!(!count_tampered.verify(), "chunk_count is in the preimage");
    }

    #[test]
    fn test_header_sig_binds_version() {
        // Downgrade attack: relabel a v3 envelope as v2 — the preimage carries
        // version, so header_sig breaks (and the version gate rejects it first).
        let (envelope, _, _) = sealed_one_chunk();
        let mut downgraded = envelope.clone();
        downgraded.version = 2;
        assert!(!downgraded.verify());
    }

    #[test]
    fn test_cross_object_signatures_are_rejected() {
        // A chunk-manifest signature is a bare sign(blake3(manifest)) — using
        // it as header_sig must fail: the domain prefix makes it a parse-level
        // mismatch, not a coincidence of layouts.
        let (envelope, _, _) = sealed_one_chunk();
        let mut forged = envelope.clone();

        let signed_manifest: SignedManifest =
            bincode::deserialize(&envelope.chunks[0].manifest).expect("chunk manifest");
        let chunk_sig: [u8; 64] = signed_manifest.sig.try_into().expect("64-byte sig");
        forged.header_sig = chunk_sig.to_vec();

        assert!(
            !forged.verify(),
            "a chunk signature must not verify as header_sig"
        );

        // And an auth-style signature over unrelated data with the same key:
        let (envelope2, issuer, _) = sealed_one_chunk();
        let mut forged2 = envelope2.clone();
        let unrelated_sig = issuer.signing.sign(b"auth challenge data");
        forged2.header_sig = unrelated_sig.to_bytes().to_vec();
        assert!(
            !forged2.verify(),
            "an auth-style signature must not verify as header_sig"
        );
    }

    #[test]
    fn test_same_issuer_chunk_splice_is_rejected() {
        // Two envelopes from the SAME issuer (chunk signatures stay
        // individually valid after moving). Splicing chunks across them must
        // fail: the preimage covers the ordered chunk-manifest hashes.
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();

        let mut payload_a = vec![0u8; DEFAULT_CHUNK_SIZE * 2];
        for (i, b) in payload_a.iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        let mut payload_b = vec![0u8; DEFAULT_CHUNK_SIZE * 2];
        for (i, b) in payload_b.iter_mut().enumerate() {
            *b = (i % 251) as u8; // different pattern, same length
        }

        let envelope_a = seal(&payload_a, &issuer, &beneficiary);
        let envelope_b = seal(&payload_b, &issuer, &beneficiary);
        assert_eq!(envelope_a.chunks.len(), 2);
        assert_eq!(envelope_b.chunks.len(), 2);

        // Swap chunk 1 of A with chunk 1 of B (same sequence number).
        //
        // Boundary note (per the approved A2-bis layout): the preimage binds
        // each chunk's MANIFEST hash, not its ciphertext — the chunk signature
        // covers the manifest bytes only. Two same-size chunks sealed in the
        // same second have identical manifests, so this swap is not visible
        // to the public verify(). It is still not a forgery: each envelope
        // derives its key from its own random salt, so the spliced ciphertext
        // fails the beneficiary's AEAD gate at unseal — content can only be
        // corrupted, never redirected.
        let mut spliced = envelope_a.clone();
        spliced.chunks[1] = envelope_b.chunks[1].clone();
        assert!(
            spliced.verify(),
            "identical manifests keep the public screen blind (documented boundary)"
        );
        assert!(
            spliced.unseal(&beneficiary.ka).is_err(),
            "the spliced chunk must fail the key-holder's AEAD gate"
        );

        // But a chunk whose MANIFEST differs (different chunk_size) changes
        // the preimage row and must fail the public screen.
        let mut payload_c = vec![0u8; DEFAULT_CHUNK_SIZE * 2];
        payload_c.truncate(DEFAULT_CHUNK_SIZE + 100); // different last-chunk size
        let envelope_c = seal(&payload_c, &issuer, &beneficiary);
        let mut spliced_c = envelope_a.clone();
        spliced_c.chunks[1] = envelope_c.chunks[1].clone();
        assert!(
            !spliced_c.verify(),
            "a chunk with a different manifest must fail header_sig"
        );

        // Drop a chunk (chunk_count no longer matches, and preimage changes).
        let mut dropped = envelope_a.clone();
        dropped.chunks.truncate(1);
        assert!(!dropped.verify(), "dropping a chunk must fail");

        // Reorder chunks in the array: the preimage is defined over ASCENDING
        // SEQUENCE (A2-bis), not array order, so a reordered envelope is the
        // same authenticated chunk set and still verifies + unseals identically.
        // This is benign: sequence numbers, not positions, carry the binding.
        let mut reordered = envelope_a.clone();
        reordered.chunks.reverse();
        assert!(
            reordered.verify(),
            "reordering is sequence-normalized, not a forgery"
        );
        let plain_a = envelope_a.unseal(&beneficiary.ka).unwrap();
        let plain_r = reordered.unseal(&beneficiary.ka).unwrap();
        assert_eq!(plain_a, plain_r, "reordering must not change the payload");
    }

    #[test]
    fn test_preimage_rejects_gappy_chunk_sets() {
        let (envelope, _, _) = sealed_one_chunk();
        // Duplicate a chunk and bump the declared count: sequence is no
        // longer gap-free, so preimage construction itself fails.
        let mut gappy = envelope.clone();
        gappy.chunks.push(gappy.chunks[0].clone());
        gappy.metadata.chunk_count = 2;
        assert!(gappy.header_preimage().is_err());
        assert!(!gappy.verify());
    }

    // ── golden vector: pin the preimage + header_sig bytes ──

    /// Builds the fully deterministic golden fixture: fixed seeds, fixed
    /// salt, fixed metadata, hand-built chunk. Nothing depends on wall-clock
    /// time or OS randomness, so the preimage and signature are identical on
    /// every run and platform.
    fn build_golden_envelope() -> (Envelope, Vec<u8>) {
        let issuer_seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let issuer_signing = SigningKey::from_bytes(&issuer_seed);
        let issuer_ka = x25519_dalek::StaticSecret::from(issuer_seed);
        let beneficiary_seed: [u8; 32] = core::array::from_fn(|i| 255 - i as u8);
        let beneficiary_id = VerifyingKey::from_bytes(&beneficiary_seed).expect("valid key");
        let beneficiary_ka =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(beneficiary_seed));

        let metadata = EnvelopeMetadata {
            created_at: 0x1122_3344_5566_7788,
            payload_size: 21, // b"golden vector payload".len()
            chunk_count: 1,
            aead_algorithm: AeadAlgorithm::Aes256Gcm as u8,
            signature_algorithm: SignatureAlgorithm::Ed25519 as u8,
            hash_algorithm: HashAlgorithm::Blake3 as u8,
        };
        let hkdf_salt = [7u8; 32];

        let (encryption_key, nonce_prefix) =
            derive_shared_encryption_key_v3(&issuer_ka, &beneficiary_ka, &hkdf_salt)
                .expect("derive");
        let chunk = Envelope::create_encrypted_chunk(
            0,
            b"golden vector payload",
            &issuer_signing,
            &encryption_key,
            &nonce_prefix,
            true,
            &metadata,
        )
        .expect("chunk");
        let chunks = vec![chunk];

        let verifying_key_bytes = issuer_signing.verifying_key().to_bytes();
        let sender_ka_bytes = x25519_dalek::PublicKey::from(&issuer_ka).to_bytes();
        let beneficiary_id_bytes = beneficiary_id.to_bytes();
        let beneficiary_ka_bytes = beneficiary_ka.to_bytes();

        let preimage = Envelope::build_header_preimage(
            &verifying_key_bytes,
            &sender_ka_bytes,
            &beneficiary_id_bytes,
            &beneficiary_ka_bytes,
            &hkdf_salt,
            &metadata,
            &chunks,
        )
        .expect("preimage");

        let mut signed = HEADER_SIG_DOMAIN.to_vec();
        signed.extend_from_slice(&preimage);
        let header_sig = issuer_signing.sign(&signed).to_bytes().to_vec();

        let envelope = Envelope {
            version: ENVELOPE_VERSION_V3,
            hkdf_salt,
            chunks,
            verifying_key_bytes,
            sender_ka_bytes,
            beneficiary_id_bytes,
            beneficiary_ka_bytes,
            metadata,
            header_sig,
        };
        (envelope, preimage)
    }

    #[test]
    fn test_golden_header_preimage_and_sig() {
        let (envelope, preimage) = build_golden_envelope();

        // Preimage length: 1 + 5*32 + 8 + 8 + 4 + 3 + 1*32 = 216 bytes.
        assert_eq!(preimage.len(), 216, "A2-bis preimage length");

        // Byte layout spot checks (little-endian, exact order).
        let issuer_seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let beneficiary_seed: [u8; 32] = core::array::from_fn(|i| 255 - i as u8);
        let issuer_vk = SigningKey::from_bytes(&issuer_seed)
            .verifying_key()
            .to_bytes();
        let issuer_ka_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(issuer_seed))
                .to_bytes();
        let beneficiary_ka_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(beneficiary_seed))
                .to_bytes();
        assert_eq!(preimage[0], 3, "version byte");
        assert_eq!(&preimage[1..33], &issuer_vk, "verifying_key_bytes");
        assert_eq!(&preimage[33..65], &issuer_ka_pub, "sender_ka_bytes");
        assert_eq!(&preimage[65..97], &beneficiary_seed, "beneficiary_id_bytes");
        assert_eq!(
            &preimage[97..129],
            &beneficiary_ka_pub,
            "beneficiary_ka_bytes"
        );
        assert_eq!(&preimage[129..161], &[7u8; 32], "hkdf_salt");
        assert_eq!(
            &preimage[161..169],
            &0x1122_3344_5566_7788u64.to_le_bytes(),
            "created_at LE"
        );
        assert_eq!(&preimage[169..177], &21u64.to_le_bytes(), "payload_size LE");
        assert_eq!(&preimage[177..181], &1u32.to_le_bytes(), "chunk_count LE");
        assert_eq!(preimage[181], AeadAlgorithm::Aes256Gcm as u8, "aead byte");
        assert_eq!(preimage[182], SignatureAlgorithm::Ed25519 as u8, "sig byte");
        assert_eq!(preimage[183], HashAlgorithm::Blake3 as u8, "hash byte");
        // Row 13: the chunk manifest hash (32 bytes, no length prefix).
        let signed_manifest: SignedManifest =
            bincode::deserialize(&envelope.chunks[0].manifest).expect("chunk manifest");
        assert_eq!(
            &preimage[184..216],
            blake3::hash(&signed_manifest.manifest).as_bytes(),
            "chunk manifest hash, ascending sequence, no length prefix"
        );

        // The golden envelope verifies, and unseals with the beneficiary KA secret.
        assert!(envelope.verify(), "golden envelope must verify");
        let beneficiary_ka = x25519_dalek::StaticSecret::from(beneficiary_seed);
        let payload = envelope.unseal(&beneficiary_ka).expect("golden unseal");
        assert_eq!(payload, b"golden vector payload".to_vec());

        // Pin the exact preimage hash so any layout drift is caught. The
        // value is deterministic; if the layout EVER changes deliberately,
        // update it in the same commit and say so.
        let computed = blake3::hash(&preimage).to_hex().to_string();
        if PINNED_GOLDEN_PREIMAGE_HASH == "__compute_and_pin__" {
            // Not pinned yet: print for capture. Fails so the pin is not forgotten.
            panic!("pin this golden preimage hash: {computed}");
        }
        assert_eq!(
            computed, PINNED_GOLDEN_PREIMAGE_HASH,
            "golden preimage hash must match the pin"
        );
    }

    // ── AnyEnvelope dispatch ──

    #[test]
    fn test_any_envelope_bincode_dispatch() {
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();
        let envelope = seal(b"bincode dispatch", &issuer, &beneficiary);

        let bytes = bincode::serialize(&envelope).expect("serialize");
        let any = AnyEnvelope::from_bincode(&bytes).expect("dispatch");
        assert!(matches!(any, AnyEnvelope::V3(_)));
        assert!(any.verify());

        // v2 via bincode: byte 0 is 2.
        let legacy_signer = SigningKey::generate(&mut os_rng());
        let legacy_beneficiary = SigningKey::generate(&mut os_rng());
        let legacy = crate::envelope_legacy::LegacyEnvelopeV2::seal_for_test(
            b"legacy",
            &legacy_signer,
            &legacy_beneficiary.verifying_key(),
        )
        .expect("legacy fixture");
        let legacy_bytes = bincode::serialize(&legacy).expect("serialize legacy");
        assert_eq!(legacy_bytes[0], 2);
        let any2 = AnyEnvelope::from_bincode(&legacy_bytes).expect("dispatch v2");
        assert!(matches!(any2, AnyEnvelope::V2(_)));

        // Unknown version byte fails closed.
        let mut bogus = legacy_bytes.clone();
        bogus[0] = 9;
        assert!(AnyEnvelope::from_bincode(&bogus).is_err());
        assert!(AnyEnvelope::from_bincode(&[]).is_err());
    }

    #[test]
    fn test_any_envelope_json_dispatch_unknown_version() {
        let bad = r#"{"version": 99, "hkdf_salt": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}"#;
        assert!(serde_json::from_str::<AnyEnvelope>(bad).is_err());
        let missing =
            r#"{"hkdf_salt": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}"#;
        assert!(serde_json::from_str::<AnyEnvelope>(missing).is_err());
    }

    #[test]
    fn test_any_envelope_strict_vs_legacy_policy() {
        let legacy_signer = SigningKey::generate(&mut os_rng());
        let legacy_beneficiary = SigningKey::generate(&mut os_rng());
        let legacy = crate::envelope_legacy::LegacyEnvelopeV2::seal_for_test(
            b"policy test",
            &legacy_signer,
            &legacy_beneficiary.verifying_key(),
        )
        .expect("legacy fixture");

        let any = AnyEnvelope::V2(legacy);

        // Strict paths refuse.
        assert!(!any.verify());
        assert!(any
            .unseal(BeneficiaryKey::Legacy(&legacy_beneficiary))
            .is_err());

        // Policy-token paths accept.
        assert!(any.verify_allowing_legacy(AllowLegacyV2));
        let payload = any
            .unseal_allowing_legacy(BeneficiaryKey::Legacy(&legacy_beneficiary), AllowLegacyV2)
            .expect("legacy unseal");
        assert_eq!(payload, b"policy test".to_vec());

        // Key-kind mismatch is an error even with the policy.
        let wrong_ka = x25519_dalek::StaticSecret::random_from_rng(&mut os_rng());
        assert!(
            any.unseal_allowing_legacy(BeneficiaryKey::Ka(&wrong_ka), AllowLegacyV2)
                .is_err(),
            "v2 hop with a v3 key kind must fail"
        );

        // v3 with a Legacy key kind is an error even with the policy.
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();
        let v3 = AnyEnvelope::V3(seal(b"kind mismatch", &issuer, &beneficiary));
        assert!(
            v3.unseal_allowing_legacy(BeneficiaryKey::Legacy(&beneficiary.signing), AllowLegacyV2)
                .is_err(),
            "v3 hop with a v2 key kind must fail"
        );
        // ...and the correct kind works without any policy.
        assert!(v3.unseal(BeneficiaryKey::Ka(&beneficiary.ka)).is_ok());
    }

    #[test]
    fn test_key_separation_signing_key_cannot_unseal() {
        // M2 acceptance: the beneficiary's Ed25519 signing key is the WRONG
        // type for v3 unseal — confidentiality rides on the independent
        // X25519 key. This is enforced by the type system; the runtime check
        // here proves the signing key's *conversion* is not what decrypts.
        let issuer = TestParty::new();
        let beneficiary = TestParty::new();
        let envelope = seal(b"separation", &issuer, &beneficiary);

        // The v2-style conversion of the beneficiary's signing key must NOT
        // derive the v3 encryption key (different DH inputs + different HKDF
        // domain), so a hypothetical misuse fails at AES-GCM.
        let converted_secret =
            x25519_dalek::StaticSecret::from(beneficiary.signing.to_scalar_bytes());
        assert!(
            envelope.unseal(&converted_secret).is_err(),
            "the converted signing key must not decrypt a v3 envelope"
        );

        // Only the independent KA secret does.
        assert!(envelope.unseal(&beneficiary.ka).is_ok());
    }
}
