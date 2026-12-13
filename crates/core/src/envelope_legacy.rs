//
// Copyright (c) 2025 TRUSTEDGE LABS LLC
// This source code is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Project: sealedge — Privacy and trust at the edge.
//

//! Legacy envelope format v2 — **frozen, read-only**.
//!
//! This module preserves the v2 `Envelope` exactly as it shipped: the
//! Ed25519→X25519 conversion for key agreement (`to_scalar_bytes` /
//! `to_montgomery`), the `SEALEDGE_ENVELOPE_V1` HKDF info string, and the
//! bincode field order that existing `hash()` values were computed over.
//! Changing any of it would make every existing v2 envelope undecryptable or
//! invalidate recorded hash-links.
//!
//! v2 envelopes can be **verified, unsealed, and hashed** here, but never
//! sealed (the test-only `seal_for_test` exists solely to generate fixtures).
//! New envelopes are v3 — see [`crate::envelope`] and
//! `docs/designs/envelope-v3-authenticated-metadata.md`.
//!
//! Reaching this path at all requires the explicit [`crate::AllowLegacyV2`]
//! policy token; the public verification paths never do.

use crate::format::{build_aad, SignedManifest};
use crate::{NetworkChunk, NONCE_LEN};
use anyhow::{Context, Result};
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

// Test-fixture-only imports (seal_for_test): the algorithm enum values and
// the chunk size are only needed to construct new v2 envelopes for tests.
#[cfg(test)]
use crate::format::{AeadAlgorithm, HashAlgorithm, SignatureAlgorithm};
#[cfg(test)]
use ed25519_dalek::Signer;

/// The chunk size v2 envelopes were sealed with (test fixtures only).
#[cfg(test)]
const DEFAULT_CHUNK_SIZE: usize = 64 * 1024; // 64KB chunks

/// Maximum chunk index that fits in the 3-byte nonce field (2^24 - 1).
const MAX_CHUNK_INDEX: u64 = 16_777_215;

/// The only version this legacy module understands.
const ENVELOPE_VERSION_V2: u8 = 2;

/// A sealed v2 envelope (frozen wire shape — do not reorder fields:
/// `hash()` values were computed over this exact bincode layout).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct LegacyEnvelopeV2 {
    /// Envelope format version (always 2).
    pub(crate) version: u8,
    /// Per-envelope random HKDF salt (32 bytes).
    pub(crate) hkdf_salt: [u8; 32],
    /// The collection of encrypted chunks that make up this envelope
    pub(crate) chunks: Vec<NetworkChunk>,
    /// The signing key used to create this envelope (for verification) - stored as bytes
    pub(crate) verifying_key_bytes: [u8; 32],
    /// The beneficiary public key (who this envelope is intended for) - stored as bytes
    pub(crate) beneficiary_key_bytes: [u8; 32],
    /// Optional metadata about the envelope
    pub(crate) metadata: LegacyEnvelopeMetadataV2,
}

/// v2 envelope metadata (frozen wire shape).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct LegacyEnvelopeMetadataV2 {
    /// Timestamp when the envelope was created
    pub created_at: u64,
    /// Total size of the original payload in bytes
    pub payload_size: u64,
    /// Number of chunks in this envelope
    pub chunk_count: u32,
    /// Algorithm used for encryption
    pub aead_algorithm: u8,
    /// Algorithm used for signatures
    pub signature_algorithm: u8,
    /// Algorithm used for hashing
    pub hash_algorithm: u8,
}

/// Manifest for a single chunk within a v2 envelope (frozen wire shape).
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

/// Derive shared encryption key material via X25519 ECDH key agreement and HKDF-SHA256.
///
/// **v2 semantics, preserved verbatim**: the Ed25519 signing key is converted to
/// X25519 (`SigningKey::to_scalar_bytes()` → `StaticSecret`,
/// `VerifyingKey::to_montgomery()` → `PublicKey`) — the key-separation violation
/// v3 removes. The HKDF info literal is `b"SEALEDGE_ENVELOPE_V1"` (historical
/// name; v2 envelopes were sealed with it and it must not change).
fn derive_shared_encryption_key(
    my_private_key: &SigningKey,
    their_public_key: &VerifyingKey,
    salt: &[u8; 32],
) -> Result<([u8; 32], [u8; 8])> {
    let x25519_secret = x25519_dalek::StaticSecret::from(my_private_key.to_scalar_bytes());
    let x25519_public = x25519_dalek::PublicKey::from(their_public_key.to_montgomery().to_bytes());

    let shared_secret = x25519_secret.diffie_hellman(&x25519_public);

    // Reject low-order points (all-zero shared secret = contributory behavior failure)
    if shared_secret.as_bytes().iter().all(|&b| b == 0) {
        return Err(anyhow::anyhow!("ECDH produced zero shared secret"));
    }

    let hkdf = Hkdf::<Sha256>::new(Some(salt), shared_secret.as_bytes());

    // HKDF-Expand: 40 bytes of OKM with the v2 domain separation.
    // Layout: bytes 0..32 = AES-256-GCM key, bytes 32..40 = 8-byte nonce prefix.
    let info = b"SEALEDGE_ENVELOPE_V1";
    let mut okm = [0u8; 40];
    hkdf.expand(info, &mut okm)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;

    let mut encryption_key = [0u8; 32];
    let mut nonce_prefix = [0u8; 8];
    encryption_key.copy_from_slice(&okm[0..32]);
    nonce_prefix.copy_from_slice(&okm[32..40]);

    okm.zeroize();

    Ok((encryption_key, nonce_prefix))
}

impl LegacyEnvelopeV2 {
    /// Test-only v2 seal — generates fixtures for legacy-path tests. NEVER
    /// compiled into release builds; production code seals v3 only.
    #[cfg(test)]
    pub(crate) fn seal_for_test(
        payload: &[u8],
        signing_key: &SigningKey,
        beneficiary_key: &VerifyingKey,
    ) -> Result<Self> {
        use rand::RngCore;

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("Failed to get current timestamp")?
            .as_secs();

        let chunk_count = payload.len().div_ceil(DEFAULT_CHUNK_SIZE) as u32;

        let metadata = LegacyEnvelopeMetadataV2 {
            created_at: timestamp,
            payload_size: payload.len() as u64,
            chunk_count,
            aead_algorithm: AeadAlgorithm::Aes256Gcm as u8,
            signature_algorithm: SignatureAlgorithm::Ed25519 as u8,
            hash_algorithm: HashAlgorithm::Blake3 as u8,
        };

        let mut hkdf_salt = [0u8; 32];
        rand::rng().fill_bytes(&mut hkdf_salt);

        let (mut encryption_key, nonce_prefix) =
            derive_shared_encryption_key(signing_key, beneficiary_key, &hkdf_salt)?;

        let total_chunks = payload.chunks(DEFAULT_CHUNK_SIZE).count();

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

        encryption_key.zeroize();

        Ok(LegacyEnvelopeV2 {
            version: ENVELOPE_VERSION_V2,
            hkdf_salt,
            chunks,
            verifying_key_bytes: signing_key.verifying_key().to_bytes(),
            beneficiary_key_bytes: beneficiary_key.to_bytes(),
            metadata,
        })
    }

    /// Verify the envelope's cryptographic integrity (v2 semantics, frozen).
    ///
    /// NOTE (cyberscan #1): this verifies per-chunk signatures and sequence
    /// only — envelope-level metadata, including `beneficiary_key_bytes`, is
    /// NOT authenticated in v2. That gap is why the public verification paths
    /// refuse v2 outright.
    /// Crate-only: reading a v2 envelope is reachable solely through the
    /// `AllowLegacyV2`-gated paths (`AnyEnvelope::verify_allowing_legacy`,
    /// `unseal_allowing_legacy`, receipts). Keeping this out of the public
    /// API means no downstream crate can accept a malleable v2 beneficiary
    /// without naming the policy.
    pub(crate) fn verify(&self) -> bool {
        if self.version != ENVELOPE_VERSION_V2 {
            return false;
        }

        for chunk in &self.chunks {
            if !self.verify_chunk_signature(chunk) {
                return false;
            }
        }

        if !self.verify_chunk_sequence() {
            return false;
        }

        true
    }

    /// Unseal the envelope to recover the original payload (v2 path).
    /// Crate-only (see `verify`): policy-gated paths only.
    pub(crate) fn unseal(&self, decryption_key: &SigningKey) -> Result<Vec<u8>> {
        if self.version != ENVELOPE_VERSION_V2 {
            return Err(anyhow::anyhow!(
                "Unsupported envelope version {}: this legacy reader understands only v{}",
                self.version,
                ENVELOPE_VERSION_V2
            ));
        }

        if !self.verify() {
            return Err(anyhow::anyhow!("Envelope verification failed"));
        }

        let mut sorted_chunks = self.chunks.clone();
        sorted_chunks.sort_by_key(|chunk| chunk.sequence);

        let total_chunks = sorted_chunks.len();

        let sender_public_key = VerifyingKey::from_bytes(&self.verifying_key_bytes)
            .context("Invalid sender public key in envelope")?;

        let (mut encryption_key, nonce_prefix) =
            derive_shared_encryption_key(decryption_key, &sender_public_key, &self.hkdf_salt)?;

        let mut payload = Vec::new();
        for (i, chunk) in sorted_chunks.iter().enumerate() {
            let is_last = i == total_chunks - 1;
            let decrypted = self.decrypt_chunk(chunk, &encryption_key, &nonce_prefix, is_last)?;
            payload.extend_from_slice(&decrypted);
        }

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

    /// Hash of this envelope for chaining purposes (frozen bincode layout).
    pub fn hash(&self) -> Result<[u8; 32]> {
        let envelope_bytes = bincode::serialize(self)
            .map_err(|e| anyhow::anyhow!("Failed to serialize envelope for hashing: {e}"))?;
        Ok(*blake3::hash(&envelope_bytes).as_bytes())
    }

    /// The beneficiary's Ed25519 public key (v2: identity and DH in one key).
    pub fn beneficiary(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_bytes(&self.beneficiary_key_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid beneficiary key bytes: {e}"))
    }

    /// The issuer's Ed25519 verifying key.
    pub fn issuer(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_bytes(&self.verifying_key_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid issuer key bytes: {e}"))
    }

    /// Envelope metadata.
    pub fn metadata(&self) -> &LegacyEnvelopeMetadataV2 {
        &self.metadata
    }

    /// Test-only seam: overwrite the (unauthenticated) `beneficiary_key_bytes`
    /// to demonstrate the v2 malleability v3 closes.
    #[cfg(test)]
    pub(crate) fn overwrite_beneficiary_for_test(&mut self, bytes: [u8; 32]) {
        self.beneficiary_key_bytes = bytes;
    }

    /// Create an encrypted chunk (v2 path — deterministic nonce). Test-fixture
    /// support for `seal_for_test`; kept next to its decrypt twin for symmetry.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn create_encrypted_chunk(
        sequence: u64,
        chunk_data: &[u8],
        signing_key: &SigningKey,
        encryption_key: &[u8; 32],
        nonce_prefix: &[u8; 8],
        is_last_chunk: bool,
        metadata: &LegacyEnvelopeMetadataV2,
    ) -> Result<NetworkChunk> {
        use aes_gcm::{aead::AeadInOut, Aes256Gcm, KeyInit};

        if sequence > MAX_CHUNK_INDEX {
            return Err(anyhow::anyhow!(
                "Chunk index exceeds maximum (16,777,215) — envelope too large for current nonce format"
            ));
        }

        let mut nonce = [0u8; NONCE_LEN];
        nonce[0..8].copy_from_slice(nonce_prefix);
        let idx_be = (sequence as u32).to_be_bytes();
        nonce[8..11].copy_from_slice(&idx_be[1..4]);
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

        let manifest_hash = blake3::hash(&manifest_bytes);
        let manifest_signature = signing_key.sign(manifest_hash.as_bytes());

        let signed_manifest = SignedManifest {
            manifest: manifest_bytes,
            sig: manifest_signature.to_bytes().to_vec(),
            pubkey: signing_key.verifying_key().to_bytes().to_vec(),
        };

        let header_hash = blake3::hash(b"ENVELOPE_V1");
        let aad = build_aad(
            header_hash.as_bytes(),
            sequence,
            &nonce,
            manifest_hash.as_bytes(),
            chunk_data.len() as u32,
        );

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

        let signed_manifest_bytes =
            bincode::serialize(&signed_manifest).context("Failed to serialize signed manifest")?;

        Ok(NetworkChunk::new(
            sequence,
            ciphertext,
            signed_manifest_bytes,
            nonce,
        ))
    }

    /// Verify a chunk's cryptographic signature (v2 semantics, frozen).
    fn verify_chunk_signature(&self, chunk: &NetworkChunk) -> bool {
        let signed_manifest: SignedManifest = match bincode::deserialize(&chunk.manifest) {
            Ok(sm) => sm,
            Err(_) => return false,
        };

        let manifest_hash = blake3::hash(&signed_manifest.manifest);

        let signature_bytes: [u8; 64] = match signed_manifest.sig.try_into() {
            Ok(bytes) => bytes,
            Err(_) => return false,
        };

        let signature = match Signature::try_from(signature_bytes.as_slice()) {
            Ok(sig) => sig,
            Err(_) => return false,
        };

        let verifying_key = match VerifyingKey::from_bytes(&self.verifying_key_bytes) {
            Ok(key) => key,
            Err(_) => return false,
        };

        verifying_key
            .verify(manifest_hash.as_bytes(), &signature)
            .is_ok()
    }

    /// Verify that all chunks are present and in sequence.
    fn verify_chunk_sequence(&self) -> bool {
        if self.chunks.len() != self.metadata.chunk_count as usize {
            return false;
        }

        let mut sequences: Vec<u64> = self.chunks.iter().map(|c| c.sequence).collect();
        sequences.sort();

        for (expected, actual) in (0..self.metadata.chunk_count as u64).zip(sequences.iter()) {
            if expected != *actual {
                return false;
            }
        }

        true
    }

    /// Decrypt a single chunk (v2 path — HKDF-once + deterministic nonce).
    fn decrypt_chunk(
        &self,
        chunk: &NetworkChunk,
        encryption_key: &[u8; 32],
        nonce_prefix: &[u8; 8],
        is_last_chunk: bool,
    ) -> Result<Vec<u8>> {
        use aes_gcm::{aead::AeadInOut, Aes256Gcm, KeyInit};

        let signed_manifest: SignedManifest = bincode::deserialize(&chunk.manifest)
            .context("Failed to deserialize signed manifest")?;

        let manifest: ChunkManifest = bincode::deserialize(&signed_manifest.manifest)
            .context("Failed to deserialize chunk manifest")?;

        if manifest.sequence > MAX_CHUNK_INDEX {
            return Err(anyhow::anyhow!(
                "Chunk index exceeds maximum (16,777,215) — envelope too large for current nonce format"
            ));
        }

        let mut nonce = [0u8; NONCE_LEN];
        nonce[0..8].copy_from_slice(nonce_prefix);
        let idx_be = (manifest.sequence as u32).to_be_bytes();
        nonce[8..11].copy_from_slice(&idx_be[1..4]);
        nonce[11] = if is_last_chunk { 0xFF } else { 0x00 };

        let header_hash = blake3::hash(b"ENVELOPE_V1");
        let manifest_hash = blake3::hash(&signed_manifest.manifest);
        let aad = build_aad(
            header_hash.as_bytes(),
            manifest.sequence,
            &nonce,
            manifest_hash.as_bytes(),
            manifest.chunk_size,
        );

        let cipher = Aes256Gcm::new_from_slice(encryption_key)
            .context("Failed to create cipher for v2 decryption")?;

        let nonce_array: &[u8; 12] = nonce
            .as_slice()
            .try_into()
            .context("Nonce conversion failed")?;

        let mut plaintext = chunk.data.clone();
        cipher
            .decrypt_in_place(nonce_array.into(), &aad, &mut plaintext)
            .map_err(|e| anyhow::anyhow!("V2 decryption failed: {:?}", e))?;

        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The frozen v2 fixture path roundtrips: seal → verify → unseal with the
    /// beneficiary's Ed25519 key (v2 derived DH from the signing key via
    /// scalar conversion — the exact code path preserved verbatim).
    #[test]
    fn legacy_v2_fixture_roundtrips() {
        let signer = SigningKey::generate(&mut crate::crypto::os_rng());
        let beneficiary = SigningKey::generate(&mut crate::crypto::os_rng());

        let envelope = LegacyEnvelopeV2::seal_for_test(
            b"legacy payload",
            &signer,
            &beneficiary.verifying_key(),
        )
        .expect("fixture");
        assert!(envelope.verify(), "v2 fixture must verify");
        assert_eq!(
            envelope.issuer().unwrap(),
            signer.verifying_key(),
            "issuer is the signer"
        );
        assert_eq!(
            envelope.beneficiary().unwrap(),
            beneficiary.verifying_key(),
            "beneficiary is the pinned key"
        );

        let plaintext = envelope
            .unseal(&beneficiary)
            .expect("beneficiary unseals v2");
        assert_eq!(plaintext, b"legacy payload".to_vec());

        // Wrong key cannot unseal.
        let outsider = SigningKey::generate(&mut crate::crypto::os_rng());
        assert!(envelope.unseal(&outsider).is_err());
    }

    /// v2 malleability, documented: the beneficiary field is NOT covered by
    /// any envelope-level signature, so rewriting it keeps verify() true.
    /// This is exactly the gap the v3 header signature (A1/A2-bis) closes —
    /// see envelope::tests::test_verify_receipt_chain_with_keys_rejects_final_hop_beneficiary_rewrite
    /// for the v3 counterpart where the same rewrite fails verification.
    #[test]
    fn legacy_v2_beneficiary_is_malleable_documented() {
        let signer = SigningKey::generate(&mut crate::crypto::os_rng());
        let beneficiary = SigningKey::generate(&mut crate::crypto::os_rng());
        let attacker = SigningKey::generate(&mut crate::crypto::os_rng());

        let mut envelope = LegacyEnvelopeV2::seal_for_test(
            b"legacy payload",
            &signer,
            &beneficiary.verifying_key(),
        )
        .expect("fixture");

        envelope.overwrite_beneficiary_for_test(attacker.verifying_key().to_bytes());
        assert!(
            envelope.verify(),
            "v2 has no header signature: the rewritten beneficiary still verifies"
        );
        assert_eq!(envelope.beneficiary().unwrap(), attacker.verifying_key());
    }
}
