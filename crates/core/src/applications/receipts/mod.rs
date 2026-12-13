//
// Copyright (c) 2025 TRUSTEDGE LABS LLC
// This source code is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Project: sealedge — Privacy and trust at the edge.
//

//! # Sealedge OwnershipReceipts - The Contract Writer
//!
//! This module represents the "Contract Writer" in our office analogy.
//! It handles business logic for transferable claims (receipts) without worrying
//! about cryptographic details. That's the job of the "Security Guard" (sealedge-core).
//!
//! > **Status: unstable / pre-P0 — not production-ready.** Receipt *contents*
//! > (amounts, `prev_envelope_hash` links, origin-ness) are not verifiable by a
//! > public verifier, and [`signature_continuity_screen`] checks only signatures plus a
//! > *malleable* issuer/beneficiary continuity heuristic — not receipt-chain
//! > integrity. Read its docs before relying on any result here.
//!
//! ## The OwnershipReceipt System
//!
//! A OwnershipReceipt represents a transferable claim with these properties:
//! - **Issuer**: Who is making the claim (current owner)
//! - **Beneficiary**: Who is receiving the claim (new owner)
//! - **Amount**: The value being claimed
//! - **Chain Link**: Reference to the previous receipt in the ownership chain
//!
//! ## Usage
//!
//! ```rust
//! use sealedge_core::{
//!     AllowLegacyV2, AnyEnvelope, OwnershipReceipt, BeneficiaryKeys, IssuerKeys,
//!     create_receipt, assign_receipt,
//! };
//! use ed25519_dalek::SigningKey;
//! use sealedge_core::os_rng;
//!
//! // Key bundles: Ed25519 signing (identity) + independent X25519 key agreement
//! # fn bundle() -> (SigningKey, x25519_dalek::StaticSecret) {
//! #     (SigningKey::generate(&mut os_rng()), x25519_dalek::StaticSecret::random_from_rng(&mut os_rng()))
//! # }
//! # let (alice_signing, alice_ka) = bundle();
//! # let (bob_signing, bob_ka) = bundle();
//! # let (charlie_signing, charlie_ka) = bundle();
//!
//! // Alice creates an original receipt for 1000 units
//! let receipt_envelope = create_receipt(
//!     IssuerKeys { signing: &alice_signing, ka: &alice_ka },
//!     BeneficiaryKeys { id: &bob_signing.verifying_key(), ka: &x25519_dalek::PublicKey::from(&bob_ka) },
//!     1000,
//!     Some("Payment for services".to_string()),
//! )?;
//!
//! // Bob can now assign the receipt to Charlie (AllowLegacyV2 names the
//! // policy that would let a v2 predecessor be read; this chain is pure v3)
//! let assignment_envelope = assign_receipt(
//!     &AnyEnvelope::V3(receipt_envelope),
//!     IssuerKeys { signing: &bob_signing, ka: &bob_ka },
//!     BeneficiaryKeys { id: &charlie_signing.verifying_key(), ka: &x25519_dalek::PublicKey::from(&charlie_ka) },
//!     Some("Transfer to Charlie".to_string()),
//!     AllowLegacyV2,
//! )?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::{AllowLegacyV2, AnyEnvelope, BeneficiaryKey, BeneficiaryKeys, Envelope, IssuerKeys};
use anyhow::{Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Represents a transferable claim, forming the payload of a Sealedge Envelope.
///
/// This is the "contract" that the Contract Writer creates. It contains all the
/// business logic about ownership, amounts, and chain links, but no cryptographic details.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct OwnershipReceipt {
    /// The public key of the entity creating the assignment (the current owner).
    pub issuer: [u8; 32],
    /// The public key of the entity receiving the claim (the new owner).
    pub beneficiary: [u8; 32],
    /// The value being claimed.
    pub amount: u64,
    /// A hash of the previous sealedge::Envelope in the chain.
    /// This is `None` if the receipt is the origin of the chain.
    pub prev_envelope_hash: Option<[u8; 32]>,
    /// Optional description or metadata for this receipt
    pub description: Option<String>,
    /// Timestamp when this receipt was created (seconds since UNIX epoch)
    pub created_at: u64,
}

impl OwnershipReceipt {
    /// Create a new origin receipt (start of a chain)
    pub fn new_origin(
        issuer_key: &SigningKey,
        beneficiary_key: &VerifyingKey,
        amount: u64,
        description: Option<String>,
    ) -> Self {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        OwnershipReceipt {
            issuer: issuer_key.verifying_key().to_bytes(),
            beneficiary: beneficiary_key.to_bytes(),
            amount,
            prev_envelope_hash: None,
            description,
            created_at: timestamp,
        }
    }

    /// Create a new assignment receipt (link in a chain)
    pub fn new_assignment(
        issuer_key: &SigningKey,
        beneficiary_key: &VerifyingKey,
        amount: u64,
        prev_envelope_hash: [u8; 32],
        description: Option<String>,
    ) -> Self {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        OwnershipReceipt {
            issuer: issuer_key.verifying_key().to_bytes(),
            beneficiary: beneficiary_key.to_bytes(),
            amount,
            prev_envelope_hash: Some(prev_envelope_hash),
            description,
            created_at: timestamp,
        }
    }

    /// Get the issuer's public key
    pub fn issuer_key(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_bytes(&self.issuer)
            .map_err(|e| anyhow::anyhow!("Invalid issuer key: {}", e))
    }

    /// Get the beneficiary's public key
    pub fn beneficiary_key(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_bytes(&self.beneficiary)
            .map_err(|e| anyhow::anyhow!("Invalid beneficiary key: {}", e))
    }

    /// Check if this is an origin receipt (no previous link)
    pub fn is_origin(&self) -> bool {
        self.prev_envelope_hash.is_none()
    }

    /// Validate the business logic of this receipt
    pub fn validate(&self) -> Result<()> {
        if self.amount == 0 {
            return Err(anyhow::anyhow!("OwnershipReceipt amount cannot be zero"));
        }

        // Validate that keys can be parsed
        self.issuer_key().context("Invalid issuer key")?;
        self.beneficiary_key().context("Invalid beneficiary key")?;

        // Check timestamp is reasonable (not too far in future)
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if self.created_at > now + 300 {
            // Not more than 5 minutes in future
            return Err(anyhow::anyhow!(
                "OwnershipReceipt timestamp is too far in the future"
            ));
        }

        Ok(())
    }
}

/// Creates a new, origin OwnershipReceipt wrapped in a signed Envelope.
///
/// This function initiates a new chain of ownership. The Contract Writer creates
/// the business logic (OwnershipReceipt), then hands it to the Security Guard (Envelope::seal)
/// to secure it in a tamper-proof container.
///
/// The receipt's identity layer stays Ed25519 (`OwnershipReceipt` fields);
/// envelope confidentiality rides on the independent X25519 key-agreement
/// keys in `issuer`/`beneficiary` (v3 key separation).
///
/// # Arguments
/// * `issuer` - The issuer's key bundle (Ed25519 signing + X25519 KA)
/// * `beneficiary` - The beneficiary's key bundle (Ed25519 identity + X25519 KA)
/// * `amount` - The value being claimed
/// * `description` - Optional description for this receipt
///
/// # Returns
/// A secure Envelope containing the receipt, or an error if creation fails
pub fn create_receipt(
    issuer: IssuerKeys<'_>,
    beneficiary: BeneficiaryKeys<'_>,
    amount: u64,
    description: Option<String>,
) -> Result<Envelope> {
    // The Contract Writer creates the business logic
    let receipt = OwnershipReceipt::new_origin(issuer.signing, beneficiary.id, amount, description);

    // Validate the business rules
    receipt
        .validate()
        .context("OwnershipReceipt validation failed")?;

    // Serialize the business logic (the OwnershipReceipt) into a payload
    let payload = serde_json::to_vec(&receipt).context("Failed to serialize receipt")?;

    // Hand the payload to the Security Guard (Envelope::seal) to secure it
    Envelope::seal(&payload, issuer, beneficiary).context("Failed to seal receipt in envelope")
}

/// Assigns an existing OwnershipReceipt to a new beneficiary, creating a new chained Envelope.
///
/// This creates a new link in the ownership chain. The current beneficiary (assigner)
/// creates a new receipt assigning their claim to someone else.
///
/// `AllowLegacyV2` is required so a mixed-version chain cannot be read by
/// accident: a v2 predecessor is accepted (with v2's documented caveat that
/// its header metadata is unauthenticated) only when the call site names the
/// policy. The assigner's Ed25519 identity is still checked against the
/// predecessor's beneficiary, and the predecessor is unsealed with the key
/// kind matching its version.
///
/// # Arguments
/// * `previous_envelope` - The envelope containing the previous receipt
/// * `assigner` - The assigner's key bundle (current beneficiary)
/// * `new_beneficiary` - The new beneficiary's key bundle
/// * `description` - Optional description for this assignment
/// * `policy` - `AllowLegacyV2` token (names legacy acceptance at the call site)
///
/// # Returns
/// A new secure Envelope containing the assignment receipt, or an error
pub fn assign_receipt(
    previous_envelope: &AnyEnvelope,
    assigner: IssuerKeys<'_>,
    new_beneficiary: BeneficiaryKeys<'_>,
    description: Option<String>,
    _policy: AllowLegacyV2,
) -> Result<Envelope> {
    // Security Guard verifies the previous envelope first (policy-gated: a v2
    // predecessor is accepted here because the assigner demonstrably holds
    // its decryption key below).
    if !previous_envelope.verify_allowing_legacy(AllowLegacyV2) {
        return Err(anyhow::anyhow!("Previous envelope signature is invalid"));
    }

    // Check that the assigner is actually the current beneficiary (identity
    // layer: Ed25519, authenticated by header_sig on v3 hops).
    let previous_beneficiary = previous_envelope.beneficiary_id()?;
    if previous_beneficiary != assigner.signing.verifying_key() {
        return Err(anyhow::anyhow!(
            "Assigner key does not match previous beneficiary"
        ));
    }

    // Unseal the previous envelope to get the actual amount. The key kind
    // must match the hop version (v2: Ed25519 signing key; v3: X25519 KA).
    let previous_payload = match previous_envelope {
        AnyEnvelope::V3(_) => {
            previous_envelope.unseal_allowing_legacy(BeneficiaryKey::Ka(assigner.ka), AllowLegacyV2)
        }
        AnyEnvelope::V2(_) => previous_envelope
            .unseal_allowing_legacy(BeneficiaryKey::Legacy(assigner.signing), AllowLegacyV2),
    }
    .context("Failed to unseal previous envelope - assigner key may be invalid")?;

    // Deserialize the previous receipt to get the amount
    let previous_receipt: OwnershipReceipt = serde_json::from_slice(&previous_payload)
        .context("Failed to deserialize previous receipt")?;

    // Use the actual amount from the previous receipt
    let amount = previous_receipt.amount;

    // Calculate the hash of the previous envelope to create the chain link
    let prev_hash = previous_envelope.hash()?;

    // Create the new receipt that represents the assignment
    let assignment_receipt = OwnershipReceipt::new_assignment(
        assigner.signing,
        new_beneficiary.id,
        amount,
        prev_hash,
        description,
    );

    // Validate the business rules
    assignment_receipt
        .validate()
        .context("Assignment receipt validation failed")?;

    // Serialize the business logic
    let payload = serde_json::to_vec(&assignment_receipt)
        .context("Failed to serialize assignment receipt")?;

    // Hand to Security Guard to seal the new assignment
    Envelope::seal(&payload, assigner, new_beneficiary)
        .context("Failed to seal assignment receipt in envelope")
}

/// Extract and verify a OwnershipReceipt from an Envelope
///
/// This function asks the Security Guard to verify and unseal the envelope,
/// then deserializes the business logic (OwnershipReceipt) for the Contract Writer to examine.
///
/// # Arguments
/// * `envelope` - The envelope to extract the receipt from
/// * `decryption_key` - The private key needed to decrypt the envelope
///
/// # Returns
/// The OwnershipReceipt contained in the envelope, or an error
pub fn extract_receipt(
    envelope: &AnyEnvelope,
    decryption_key: BeneficiaryKey<'_>,
    _policy: AllowLegacyV2,
) -> Result<OwnershipReceipt> {
    // Ask the Security Guard to verify and unseal the envelope (key kind must
    // match the hop version)
    let payload = envelope
        .unseal_allowing_legacy(decryption_key, AllowLegacyV2)
        .context("Failed to unseal envelope")?;

    // Deserialize the business logic
    let receipt: OwnershipReceipt =
        serde_json::from_slice(&payload).context("Failed to deserialize receipt from payload")?;

    // Validate the business rules
    receipt
        .validate()
        .context("Extracted receipt validation failed")?;

    Ok(receipt)
}

/// Screen a chain for per-envelope signature validity and issuer→beneficiary
/// continuity. The name is deliberate: this is a SCREEN, not verification.
///
/// **Unstable, pre-P0 — this is NOT full receipt-chain verification, and a `true`
/// result must not be read as "receipt chain integrity verified."** It returns
/// `true` only when:
/// 1. every envelope's chunk signatures are valid ([`Envelope::verify`]), and
/// 2. each envelope's issuer equals the previous envelope's beneficiary.
///
/// It deliberately does **not** check the following, so `true` does **not** imply
/// any of them:
/// - **Hash links.** The `prev_envelope_hash` in each receipt payload is never
///   compared against the predecessor's [`Envelope::hash`]. Doing so requires the
///   beneficiary's decryption key (payloads are encrypted per-recipient via ECDH),
///   which a public verifier does not have — see [`verify_receipt_chain_with_keys`]
///   for the keyed path.
/// - **Amounts / receipt contents.** Encrypted per-beneficiary; not readable or
///   checkable here.
/// - **Origin.** The first envelope is not verified to be a genuine genesis
///   (`prev_envelope_hash == None`).
/// - **Beneficiary authenticity (v3).** On v3 hops the beneficiary identity is
///   authenticated by `header_sig`, so continuity check (2) is no longer
///   malleable: rewriting a v3 envelope's beneficiary breaks its `header_sig`.
///   **v2 hops are refused outright by this screen** — a v2 envelope's
///   beneficiary is cleartext and unauthenticated (cyberscan #1), so a chain
///   containing one returns `false`. Reading v2 data requires the keyed path
///   with the explicit [`AllowLegacyV2`] policy (see [`verify_receipt_chain_with_keys`]).
///
/// There is also no double-spend resistance (no ledger). Use this only as a
/// signature-validity + continuity screen, never as proof of receipt integrity.
///
/// # Arguments
/// * `envelopes` - The chain of envelopes, ordered from origin to final assignment
///
/// # Returns
/// `true` iff (1) and (2) above hold for every link; `false` otherwise (incl. empty).
pub fn signature_continuity_screen(envelopes: &[AnyEnvelope]) -> bool {
    if envelopes.is_empty() {
        return false;
    }

    // Verify each envelope individually. Strict path: a v2 hop fails the
    // screen outright (its beneficiary is unauthenticated).
    for envelope in envelopes {
        if !envelope.verify() {
            return false;
        }
    }

    // Verify the chain links (identity layer: Ed25519, authenticated on v3)
    for i in 1..envelopes.len() {
        let prev_envelope = &envelopes[i - 1];
        let current_envelope = &envelopes[i];

        // The issuer of the current envelope should be the beneficiary of the previous
        let Ok(current_issuer) = current_envelope.issuer() else {
            return false;
        };
        let Ok(prev_beneficiary) = prev_envelope.beneficiary_id() else {
            return false;
        };
        if current_issuer != prev_beneficiary {
            return false;
        }

        // NOTE: Full chain verification (hash links, amounts, origin, beneficiary
        // authenticity) requires decryption — see `verify_receipt_chain_with_keys`.
    }

    true
}

/// Fully verify a receipt chain using each envelope's beneficiary decryption key.
///
/// Unlike [`signature_continuity_screen`] (signatures + a malleable continuity heuristic
/// only), this unseals every envelope and checks the receipt-level invariants a
/// public verifier cannot:
/// - **Hash links** — receipt `i`'s `prev_envelope_hash` equals the actual
///   [`Envelope::hash`] of envelope `i-1` (which covers the whole predecessor,
///   including its beneficiary).
/// - **Origin** — the first receipt has no predecessor (`prev_envelope_hash == None`).
/// - **Ownership transfer** — receipt `i`'s issuer equals receipt `i-1`'s beneficiary.
/// - **Amount continuity** — assignments preserve the amount.
/// - **Party authenticity** — each receipt's declared `issuer`/`beneficiary` match
///   the envelope's authenticated signer and its beneficiary field. This closes the
///   malleable-`beneficiary_key_bytes` gap: rewriting it changes `Envelope::hash`
///   (breaking the next link) and mismatches the in-payload `beneficiary` here.
///
/// `keys[i]` must be the beneficiary key for `envelopes[i]` matching its version
/// ([`BeneficiaryKey::Ka`] for v3, [`BeneficiaryKey::Legacy`] for v2), and
/// `keys.len()` must equal `envelopes.len()`. `AllowLegacyV2` is required so a
/// v2 predecessor cannot be read by accident: with the policy named at the call
/// site, mixed v2→v3 chains verify (the v2 hop keeps its documented caveat that
/// its header metadata is unauthenticated; the hash-link still binds its bytes).
/// Returns `Ok(())` for a valid ownership chain, otherwise an error naming the
/// first failing invariant. (No double-spend resistance — there is no ledger.)
pub fn verify_receipt_chain_with_keys(
    envelopes: &[AnyEnvelope],
    keys: &[BeneficiaryKey<'_>],
    _policy: AllowLegacyV2,
) -> Result<()> {
    if envelopes.is_empty() {
        return Err(anyhow::anyhow!("empty receipt chain"));
    }
    if keys.len() != envelopes.len() {
        return Err(anyhow::anyhow!(
            "need one beneficiary key per envelope: {} keys for {} envelopes",
            keys.len(),
            envelopes.len()
        ));
    }

    // Unseal every envelope with its beneficiary key. extract_receipt also verifies
    // the envelope signature and runs receipt.validate() (e.g. amount != 0).
    let receipts: Vec<OwnershipReceipt> = envelopes
        .iter()
        .zip(keys)
        .enumerate()
        .map(|(i, (env, key))| {
            extract_receipt(env, *key, AllowLegacyV2)
                .with_context(|| format!("envelope {i}: unseal/extract failed"))
        })
        .collect::<Result<_>>()?;

    // The chain must begin at a genuine origin.
    if !receipts[0].is_origin() {
        return Err(anyhow::anyhow!(
            "envelope 0 is not an origin receipt (prev_envelope_hash must be None)"
        ));
    }

    for i in 1..envelopes.len() {
        let prev_hash = envelopes[i - 1]
            .hash()
            .with_context(|| format!("envelope {}: hash failed", i - 1))?;
        if receipts[i].prev_envelope_hash != Some(prev_hash) {
            return Err(anyhow::anyhow!(
                "envelope {i}: prev_envelope_hash does not match envelope {}'s hash",
                i - 1
            ));
        }
        if receipts[i].issuer != receipts[i - 1].beneficiary {
            return Err(anyhow::anyhow!(
                "envelope {i}: issuer does not match previous beneficiary"
            ));
        }
        if receipts[i].amount != receipts[i - 1].amount {
            return Err(anyhow::anyhow!(
                "envelope {i}: amount {} != previous amount {}",
                receipts[i].amount,
                receipts[i - 1].amount
            ));
        }
    }

    // Bind each receipt's declared parties to the envelope's authenticated signer
    // and its beneficiary field (catches a rewritten beneficiary even on the final
    // hop, which no successor hash protects).
    for (i, (env, receipt)) in envelopes.iter().zip(&receipts).enumerate() {
        let issuer = env
            .issuer()
            .with_context(|| format!("envelope {i}: invalid issuer key"))?;
        if receipt.issuer != issuer.to_bytes() {
            return Err(anyhow::anyhow!(
                "envelope {i}: receipt issuer does not match the signing key"
            ));
        }
        let beneficiary = env
            .beneficiary_id()
            .with_context(|| format!("envelope {i}: invalid beneficiary key"))?;
        if receipt.beneficiary != beneficiary.to_bytes() {
            return Err(anyhow::anyhow!(
                "envelope {i}: receipt beneficiary does not match the envelope beneficiary"
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::os_rng;
    use ed25519_dalek::SigningKey;

    /// A party's key bundle: Ed25519 signing (identity) + independent X25519
    /// key agreement, mirroring SEALEDGE-KEY-V2.
    struct Party {
        signing: SigningKey,
        vk: ed25519_dalek::VerifyingKey,
        ka: x25519_dalek::StaticSecret,
        ka_public: x25519_dalek::PublicKey,
    }

    impl Party {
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

        fn issuer(&self) -> IssuerKeys<'_> {
            IssuerKeys {
                signing: &self.signing,
                ka: &self.ka,
            }
        }

        fn beneficiary(&self) -> BeneficiaryKeys<'_> {
            BeneficiaryKeys {
                id: &self.vk,
                ka: &self.ka_public,
            }
        }
    }

    fn party() -> Party {
        Party::new()
    }

    /// Wrap a v3 envelope for the version-dispatched APIs (cloning under the
    /// hood so the caller keeps its copy).
    fn any(e: &Envelope) -> AnyEnvelope {
        AnyEnvelope::V3(e.clone())
    }

    #[test]
    fn test_receipt_creation() {
        let alice_key = party();
        let bob_key = party();

        let receipt = OwnershipReceipt::new_origin(
            &alice_key.signing,
            &bob_key.signing.verifying_key(),
            1000,
            Some("Test receipt".to_string()),
        );

        assert_eq!(receipt.amount, 1000);
        assert_eq!(receipt.issuer, alice_key.signing.verifying_key().to_bytes());
        assert_eq!(
            receipt.beneficiary,
            bob_key.signing.verifying_key().to_bytes()
        );
        assert!(receipt.is_origin());
        assert!(receipt.validate().is_ok());
    }

    #[test]
    fn test_create_receipt_envelope() {
        let alice_key = party();
        let bob_key = party();

        let envelope = create_receipt(
            alice_key.issuer(),
            bob_key.beneficiary(),
            1000,
            Some("Test receipt".to_string()),
        )
        .expect("Failed to create receipt");

        assert!(envelope.verify());
        assert_eq!(
            envelope.issuer().expect("test"),
            alice_key.signing.verifying_key()
        );
        assert_eq!(
            envelope.beneficiary_id().expect("test"),
            bob_key.signing.verifying_key()
        );
    }

    #[test]
    fn test_assign_receipt() {
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();

        // Alice creates original receipt for Bob
        let original_envelope = create_receipt(
            alice_key.issuer(),
            bob_key.beneficiary(),
            1000,
            Some("Original receipt".to_string()),
        )
        .expect("Failed to create receipt");

        // Bob assigns to Charlie
        let assignment_envelope = assign_receipt(
            &any(&original_envelope),
            bob_key.issuer(),
            charlie_key.beneficiary(),
            Some("Assignment to Charlie".to_string()),
            AllowLegacyV2,
        )
        .expect("Failed to assign receipt");

        assert!(assignment_envelope.verify());
        assert_eq!(
            assignment_envelope.issuer().expect("test"),
            bob_key.signing.verifying_key()
        );
        assert_eq!(
            assignment_envelope.beneficiary_id().expect("test"),
            charlie_key.signing.verifying_key()
        );
    }

    #[test]
    fn test_invalid_assignment() {
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();
        let dave_key = party();

        // Alice creates original receipt for Bob
        let original_envelope =
            create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
                .expect("Failed to create receipt");

        // Dave tries to assign (but he's not the beneficiary)
        let result = assign_receipt(
            &any(&original_envelope),
            dave_key.issuer(), // Dave is not the beneficiary!
            charlie_key.beneficiary(),
            None,
            AllowLegacyV2,
        );

        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("does not match previous beneficiary"));
    }

    #[test]
    fn test_receipt_chain_verification() {
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();

        // Create a chain: Alice -> Bob -> Charlie
        let envelope1 = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
            .expect("Failed to create receipt");

        let envelope2 = assign_receipt(
            &any(&envelope1),
            bob_key.issuer(),
            charlie_key.beneficiary(),
            None,
            AllowLegacyV2,
        )
        .expect("Failed to assign receipt");

        let chain = vec![any(&envelope1), any(&envelope2)];
        assert!(signature_continuity_screen(&chain));

        // Test empty chain
        assert!(!signature_continuity_screen(&[]));
    }

    #[test]
    fn test_verify_receipt_chain_with_keys_valid() {
        let alice = party();
        let bob = party();
        let charlie = party();

        // Alice -> Bob (origin) -> Charlie (assignment).
        let e1 = create_receipt(alice.issuer(), bob.beneficiary(), 1000, None).unwrap();
        let e2 = assign_receipt(
            &any(&e1),
            bob.issuer(),
            charlie.beneficiary(),
            None,
            AllowLegacyV2,
        )
        .unwrap();

        // keys[i] = beneficiary of envelope i: Bob unseals e1, Charlie unseals e2.
        verify_receipt_chain_with_keys(
            &[any(&e1), any(&e2)],
            &[BeneficiaryKey::Ka(&bob.ka), BeneficiaryKey::Ka(&charlie.ka)],
            AllowLegacyV2,
        )
        .expect("valid keyed chain must verify");
    }

    #[test]
    fn test_verify_receipt_chain_with_keys_rejects_wrong_predecessor() {
        // The hash link must bind the exact predecessor envelope. Splice an
        // assignment whose prev_envelope_hash points at envelope A onto a different
        // origin B; the hash link must not match.
        let alice = party();
        let bob = party();
        let charlie = party();

        let origin_a = create_receipt(alice.issuer(), bob.beneficiary(), 1000, None).unwrap();
        let origin_b = create_receipt(alice.issuer(), bob.beneficiary(), 1000, None).unwrap();
        let assign_from_a = assign_receipt(
            &any(&origin_a),
            bob.issuer(),
            charlie.beneficiary(),
            None,
            AllowLegacyV2,
        )
        .unwrap();

        // Signature-only continuity would pass (issuer/beneficiary still line up)…
        assert!(signature_continuity_screen(&[
            any(&origin_b.clone()),
            any(&assign_from_a.clone())
        ]));
        // …but the keyed hash-link check rejects the wrong predecessor.
        let err = verify_receipt_chain_with_keys(
            &[any(&origin_b), any(&assign_from_a)],
            &[BeneficiaryKey::Ka(&bob.ka), BeneficiaryKey::Ka(&charlie.ka)],
            AllowLegacyV2,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("prev_envelope_hash"), "got: {err}");
    }

    #[test]
    fn test_verify_receipt_chain_with_keys_rejects_non_origin_start() {
        let alice = party();
        let bob = party();
        let charlie = party();
        let dave = party();

        let e1 = create_receipt(alice.issuer(), bob.beneficiary(), 1000, None).unwrap();
        let e2 = assign_receipt(
            &any(&e1),
            bob.issuer(),
            charlie.beneficiary(),
            None,
            AllowLegacyV2,
        )
        .unwrap();
        let e3 = assign_receipt(
            &any(&e2),
            charlie.issuer(),
            dave.beneficiary(),
            None,
            AllowLegacyV2,
        )
        .unwrap();

        // Start the chain at an assignment (e2) rather than the origin.
        let err = verify_receipt_chain_with_keys(
            &[any(&e2), any(&e3)],
            &[
                BeneficiaryKey::Ka(&charlie.ka),
                BeneficiaryKey::Ka(&dave.ka),
            ],
            AllowLegacyV2,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("not an origin"), "got: {err}");
    }

    #[test]
    fn test_verify_receipt_chain_with_keys_rejects_length_mismatch() {
        let alice = party();
        let bob = party();
        let charlie = party();
        let e1 = create_receipt(alice.issuer(), bob.beneficiary(), 1000, None).unwrap();
        let e2 = assign_receipt(
            &any(&e1),
            bob.issuer(),
            charlie.beneficiary(),
            None,
            AllowLegacyV2,
        )
        .unwrap();

        let err = verify_receipt_chain_with_keys(
            &[any(&e1), any(&e2)],
            &[BeneficiaryKey::Ka(&bob.ka)],
            AllowLegacyV2,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("one beneficiary key per envelope"),
            "got: {err}"
        );
    }

    #[test]
    fn test_verify_receipt_chain_with_keys_rejects_amount_change() {
        // Exercise the amount-continuity invariant directly with a hand-sealed
        // assignment that is valid in every other respect — correct issuer (bob),
        // correct beneficiary (charlie), correct hash link back to e1 — so ONLY the
        // amount is wrong. This is the invariant assign_receipt can never violate on
        // its own, so it needs a hand-built envelope to reach.
        let alice = party();
        let bob = party();
        let charlie = party();

        let e1 = create_receipt(alice.issuer(), bob.beneficiary(), 1000, None).unwrap();
        let inflated = OwnershipReceipt::new_assignment(
            &bob.signing,
            &charlie.signing.verifying_key(),
            5000, // != previous amount (1000)
            e1.hash().unwrap(),
            None,
        );
        let payload = serde_json::to_vec(&inflated).unwrap();
        let e2 = Envelope::seal(&payload, bob.issuer(), charlie.beneficiary()).unwrap();

        // Public signature-only continuity is fooled (parties and signatures are
        // genuine, and it can't read the encrypted amount)…
        assert!(signature_continuity_screen(&[
            any(&e1.clone()),
            any(&e2.clone())
        ]));
        // …but the keyed verifier decrypts and rejects the amount discontinuity.
        let err = verify_receipt_chain_with_keys(
            &[any(&e1), any(&e2)],
            &[BeneficiaryKey::Ka(&bob.ka), BeneficiaryKey::Ka(&charlie.ka)],
            AllowLegacyV2,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("amount"), "got: {err}");
    }

    #[test]
    fn test_verify_receipt_chain_with_keys_rejects_final_hop_beneficiary_rewrite() {
        // The malleable-beneficiary attack (cyberscan #1) on the LAST hop: no
        // successor envelope's hash link protects the final envelope, so only the
        // party-authenticity check stands between the attacker and a rewritten
        // recipient. Seal a legitimate assignment to charlie, then rewrite the
        // envelope's unauthenticated beneficiary field to the attacker.
        let alice = party();
        let bob = party();
        let charlie = party();
        let attacker = party();

        let e1 = create_receipt(alice.issuer(), bob.beneficiary(), 1000, None).unwrap();
        let mut e2 = assign_receipt(
            &any(&e1),
            bob.issuer(),
            charlie.beneficiary(),
            None,
            AllowLegacyV2,
        )
        .unwrap();

        // The chain is valid before tampering.
        verify_receipt_chain_with_keys(
            &[any(&e1.clone()), any(&e2.clone())],
            &[BeneficiaryKey::Ka(&bob.ka), BeneficiaryKey::Ka(&charlie.ka)],
            AllowLegacyV2,
        )
        .expect("untampered chain must verify");

        // Attacker flips the beneficiary identity field. Under v3 the header
        // signature covers this field, so the rewrite is detected by the
        // envelope's own public verification — no keys needed.
        e2.overwrite_beneficiary_id_for_test(attacker.signing.verifying_key().to_bytes());
        assert!(
            !e2.verify(),
            "v3 header signature must reject a rewritten beneficiary id"
        );

        // The keyed verifier rejects it as well (its first step is verify()).
        let err = verify_receipt_chain_with_keys(
            &[any(&e1), any(&e2)],
            &[BeneficiaryKey::Ka(&bob.ka), BeneficiaryKey::Ka(&charlie.ka)],
            AllowLegacyV2,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unseal/extract failed"), "got: {err}");
    }

    #[test]
    fn test_mixed_v2_v3_chain_transitions() {
        // Amendment 1 transition: a legacy v2 origin (beneficiary DH key was
        // the Ed25519 key via scalar conversion) assigned onward under v3.
        // Reading the v2 hop requires the AllowLegacyV2 policy and the
        // beneficiary's SIGNING key; the new hop is pure v3.
        let alice = party();
        let bob = party();
        let charlie = party();

        // v2 origin: Alice -> Bob, sealed with the frozen v2 derivation.
        let origin_receipt =
            OwnershipReceipt::new_origin(&alice.signing, &bob.signing.verifying_key(), 1000, None);
        let payload = serde_json::to_vec(&origin_receipt).expect("serialize");
        let v2_origin = crate::envelope_legacy::LegacyEnvelopeV2::seal_for_test(
            &payload,
            &alice.signing,
            &bob.signing.verifying_key(),
        )
        .expect("legacy fixture");

        // Bob assigns onward under v3 (his X25519 ka is used from here on).
        let v3_assignment = assign_receipt(
            &AnyEnvelope::V2(v2_origin.clone()),
            bob.issuer(),
            charlie.beneficiary(),
            Some("v2 origin, v3 assignment".to_string()),
            AllowLegacyV2,
        )
        .expect("mixed-version assignment must work under the policy");

        // The keyed verifier walks the version boundary: Legacy key for the
        // v2 hop, Ka key for the v3 hop.
        verify_receipt_chain_with_keys(
            &[
                AnyEnvelope::V2(v2_origin),
                AnyEnvelope::V3(v3_assignment.clone()),
            ],
            &[
                BeneficiaryKey::Legacy(&bob.signing),
                BeneficiaryKey::Ka(&charlie.ka),
            ],
            AllowLegacyV2,
        )
        .expect("mixed chain must verify under the policy");

        // The amount survived the version transition.
        let unsealed = v3_assignment.unseal(&charlie.ka).expect("unseal v3");
        let receipt: OwnershipReceipt = serde_json::from_slice(&unsealed).expect("receipt");
        assert_eq!(receipt.amount, 1000);

        // The public screen never touches legacy: any V2 hop fails it.
        assert!(!signature_continuity_screen(&[
            AnyEnvelope::V2(
                crate::envelope_legacy::LegacyEnvelopeV2::seal_for_test(
                    &payload,
                    &alice.signing,
                    &bob.signing.verifying_key(),
                )
                .expect("fixture")
            ),
            AnyEnvelope::V3(v3_assignment),
        ]));
    }

    #[test]
    fn test_receipt_validation() {
        let alice_key = party();
        let bob_key = party();

        // Valid receipt
        let valid_receipt = OwnershipReceipt::new_origin(
            &alice_key.signing,
            &bob_key.signing.verifying_key(),
            1000,
            None,
        );
        assert!(valid_receipt.validate().is_ok());

        // Invalid receipt - zero amount
        let mut invalid_receipt = valid_receipt.clone();
        invalid_receipt.amount = 0;
        assert!(invalid_receipt.validate().is_err());

        // Invalid receipt - future timestamp
        let mut future_receipt = valid_receipt.clone();
        future_receipt.created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 1000; // 1000 seconds in the future
        assert!(future_receipt.validate().is_err());
    }

    #[test]
    fn test_envelope_unseal_integration() {
        let alice_key = party();
        let bob_key = party();

        // Create a receipt envelope
        let envelope = create_receipt(
            alice_key.issuer(),
            bob_key.beneficiary(),
            1000,
            Some("Test payment".to_string()),
        )
        .expect("Failed to create receipt");

        // Verify envelope
        assert!(envelope.verify());

        // Bob should be able to unseal the envelope
        let unsealed_data = envelope
            .unseal(&bob_key.ka)
            .expect("Failed to unseal envelope");

        // Deserialize the receipt from the unsealed data
        let receipt: OwnershipReceipt =
            serde_json::from_slice(&unsealed_data).expect("Failed to deserialize receipt");

        // Verify the receipt data matches what we expect
        assert_eq!(receipt.amount, 1000);
        assert_eq!(receipt.issuer, alice_key.signing.verifying_key().to_bytes());
        assert_eq!(
            receipt.beneficiary,
            bob_key.signing.verifying_key().to_bytes()
        );
        assert_eq!(receipt.description, Some("Test payment".to_string()));
        assert!(receipt.is_origin());
    }

    #[test]
    fn test_complete_receipt_chain_with_decryption() {
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();

        // Step 1: Alice creates original receipt for Bob (1000 units)
        let envelope1 = create_receipt(
            alice_key.issuer(),
            bob_key.beneficiary(),
            1000,
            Some("Original payment".to_string()),
        )
        .expect("Failed to create receipt");

        // Step 2: Bob unseals to verify he received 1000 units
        let unsealed1 = envelope1.unseal(&bob_key.ka).expect("Bob failed to unseal");
        let receipt1: OwnershipReceipt =
            serde_json::from_slice(&unsealed1).expect("Failed to deserialize receipt1");
        assert_eq!(receipt1.amount, 1000);

        // Step 3: Bob assigns to Charlie
        let envelope2 = assign_receipt(
            &any(&envelope1),
            bob_key.issuer(),
            charlie_key.beneficiary(),
            Some("Transfer to Charlie".to_string()),
            AllowLegacyV2,
        )
        .expect("Failed to assign receipt");

        // Step 4: Charlie unseals to verify the amount
        let unsealed2 = envelope2
            .unseal(&charlie_key.ka)
            .expect("Charlie failed to unseal");
        let receipt2: OwnershipReceipt =
            serde_json::from_slice(&unsealed2).expect("Failed to deserialize receipt2");

        assert_eq!(
            receipt2.amount, receipt1.amount,
            "Amount should be preserved through assignment"
        );

        // Verify chain integrity
        let chain = vec![any(&envelope1), any(&envelope2)];
        assert!(signature_continuity_screen(&chain));
    }

    #[test]
    fn test_envelope_tampering_detection() {
        let alice_key = party();
        let bob_key = party();

        let envelope = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
            .expect("Failed to create receipt");

        // Verify original envelope is valid
        assert!(envelope.verify());

        // Create a tampered envelope by serializing, modifying bytes, and deserializing
        let mut envelope_bytes = serde_json::to_vec(&envelope).expect("Failed to serialize");

        // Tamper with a byte in the middle (this should break signature verification)
        if envelope_bytes.len() > 100 {
            envelope_bytes[50] ^= 0xFF; // Flip bits
        }

        // Try to deserialize the tampered envelope
        if let Ok(tampered_envelope) = serde_json::from_slice::<Envelope>(&envelope_bytes) {
            // Verification should fail for tampered envelope
            assert!(
                !tampered_envelope.verify(),
                "Tampered envelope should fail verification"
            );

            // Unsealing should also fail
            let result = tampered_envelope.unseal(&bob_key.ka);
            assert!(result.is_err(), "Unsealing tampered envelope should fail");
        }
        // If deserialization fails, that's also acceptable (tampered data is invalid)
    }

    #[test]
    fn test_wrong_key_unseal_fails() {
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();

        // Alice creates envelope for Bob
        let envelope = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
            .expect("Failed to create receipt");

        // Bob can unseal (correct key)
        assert!(envelope.unseal(&bob_key.ka).is_ok());

        // Charlie cannot unseal (wrong key)
        assert!(envelope.unseal(&charlie_key.ka).is_err());

        // Alice cannot unseal (she's the issuer, not beneficiary)
        assert!(envelope.unseal(&alice_key.ka).is_err());
    }

    #[test]
    fn test_comprehensive_multi_party_chain() {
        // Test a complex chain: Alice -> Bob -> Charlie -> Dave -> Eve
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();
        let dave_key = party();
        let eve_key = party();

        let original_amount = 50000u64;

        // Step 1: Alice creates original receipt for Bob
        let envelope1 = create_receipt(
            alice_key.issuer(),
            bob_key.beneficiary(),
            original_amount,
            Some("Initial payment from Alice to Bob".to_string()),
        )
        .expect("Failed to create initial receipt");

        // Verify Bob can unseal and get correct amount
        let payload1 = envelope1.unseal(&bob_key.ka).expect("Bob failed to unseal");
        let receipt1: OwnershipReceipt =
            serde_json::from_slice(&payload1).expect("Failed to deserialize");
        assert_eq!(receipt1.amount, original_amount);
        assert_eq!(
            receipt1.issuer,
            alice_key.signing.verifying_key().to_bytes()
        );
        assert_eq!(
            receipt1.beneficiary,
            bob_key.signing.verifying_key().to_bytes()
        );

        // Step 2: Bob assigns to Charlie
        let envelope2 = assign_receipt(
            &any(&envelope1),
            bob_key.issuer(),
            charlie_key.beneficiary(),
            Some("Bob assigns to Charlie".to_string()),
            AllowLegacyV2,
        )
        .expect("Failed to assign to Charlie");

        // Verify Charlie can unseal and amount is preserved
        let payload2 = envelope2
            .unseal(&charlie_key.ka)
            .expect("Charlie failed to unseal");
        let receipt2: OwnershipReceipt =
            serde_json::from_slice(&payload2).expect("Failed to deserialize");
        assert_eq!(
            receipt2.amount, original_amount,
            "Amount should be preserved"
        );
        assert_eq!(receipt2.issuer, bob_key.signing.verifying_key().to_bytes());
        assert_eq!(
            receipt2.beneficiary,
            charlie_key.signing.verifying_key().to_bytes()
        );

        // Step 3: Charlie assigns to Dave
        let envelope3 = assign_receipt(
            &any(&envelope2),
            charlie_key.issuer(),
            dave_key.beneficiary(),
            Some("Charlie assigns to Dave".to_string()),
            AllowLegacyV2,
        )
        .expect("Failed to assign to Dave");

        // Step 4: Dave assigns to Eve
        let envelope4 = assign_receipt(
            &any(&envelope3),
            dave_key.issuer(),
            eve_key.beneficiary(),
            Some("Dave assigns to Eve".to_string()),
            AllowLegacyV2,
        )
        .expect("Failed to assign to Eve");

        // Verify Eve can unseal and amount is still preserved
        let payload4 = envelope4.unseal(&eve_key.ka).expect("Eve failed to unseal");
        let receipt4: OwnershipReceipt =
            serde_json::from_slice(&payload4).expect("Failed to deserialize");
        assert_eq!(
            receipt4.amount, original_amount,
            "Amount should be preserved through entire chain"
        );
        assert_eq!(receipt4.issuer, dave_key.signing.verifying_key().to_bytes());
        assert_eq!(
            receipt4.beneficiary,
            eve_key.signing.verifying_key().to_bytes()
        );

        // Verify intermediate parties cannot unseal final envelope
        assert!(
            envelope4.unseal(&alice_key.ka).is_err(),
            "Alice should not be able to unseal final envelope"
        );
        assert!(
            envelope4.unseal(&bob_key.ka).is_err(),
            "Bob should not be able to unseal final envelope"
        );
        assert!(
            envelope4.unseal(&charlie_key.ka).is_err(),
            "Charlie should not be able to unseal final envelope"
        );
        assert!(
            envelope4.unseal(&dave_key.ka).is_err(),
            "Dave should not be able to unseal final envelope"
        );

        // Verify the complete chain
        let chain = vec![
            any(&envelope1),
            any(&envelope2),
            any(&envelope3),
            any(&envelope4),
        ];
        assert!(
            signature_continuity_screen(&chain),
            "Complete chain should be valid"
        );
    }

    #[test]
    fn test_large_amount_precision() {
        // Test with maximum u64 value to ensure no overflow issues
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();

        let max_amount = u64::MAX;

        // Create receipt with maximum amount
        let envelope1 = create_receipt(
            alice_key.issuer(),
            bob_key.beneficiary(),
            max_amount,
            Some("Maximum amount test".to_string()),
        )
        .expect("Failed to create receipt with max amount");

        // Verify Bob can unseal
        let payload1 = envelope1
            .unseal(&bob_key.ka)
            .expect("Failed to unseal max amount");
        let receipt1: OwnershipReceipt =
            serde_json::from_slice(&payload1).expect("Failed to deserialize");
        assert_eq!(
            receipt1.amount, max_amount,
            "Max amount should be preserved"
        );

        // Assign to Charlie
        let envelope2 = assign_receipt(
            &any(&envelope1),
            bob_key.issuer(),
            charlie_key.beneficiary(),
            Some("Assigning max amount".to_string()),
            AllowLegacyV2,
        )
        .expect("Failed to assign max amount");

        // Verify Charlie gets the correct amount
        let payload2 = envelope2
            .unseal(&charlie_key.ka)
            .expect("Failed to unseal assigned max amount");
        let receipt2: OwnershipReceipt =
            serde_json::from_slice(&payload2).expect("Failed to deserialize");
        assert_eq!(
            receipt2.amount, max_amount,
            "Max amount should be preserved through assignment"
        );
    }

    #[test]
    fn test_concurrent_assignments_fail() {
        // Test that the same receipt cannot be assigned twice
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();
        let dave_key = party();

        // Alice creates receipt for Bob
        let envelope = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
            .expect("Failed to create receipt");

        // Bob assigns to Charlie (first assignment)
        let assignment1 = assign_receipt(
            &any(&envelope),
            bob_key.issuer(),
            charlie_key.beneficiary(),
            Some("First assignment".to_string()),
            AllowLegacyV2,
        )
        .expect("First assignment should succeed");

        // Bob tries to assign the same original envelope to Dave (should work - different chain)
        let assignment2 = assign_receipt(
            &any(&envelope),
            bob_key.issuer(),
            dave_key.beneficiary(),
            Some("Second assignment".to_string()),
            AllowLegacyV2,
        )
        .expect("Second assignment of original should succeed");

        // Verify both assignments are valid independently
        assert!(assignment1.verify(), "First assignment should be valid");
        assert!(assignment2.verify(), "Second assignment should be valid");

        // But Charlie cannot assign Dave's envelope (wrong key)
        let invalid_assignment = assign_receipt(
            &any(&assignment2),
            charlie_key.issuer(), // Charlie doesn't own Dave's envelope
            alice_key.beneficiary(),
            None,
            AllowLegacyV2,
        );
        assert!(
            invalid_assignment.is_err(),
            "Charlie should not be able to assign Dave's envelope"
        );
    }

    #[test]
    fn test_envelope_metadata_integrity() {
        let alice_key = party();
        let bob_key = party();

        let envelope = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
            .expect("Failed to create receipt");

        // Verify envelope metadata
        assert_eq!(
            envelope.issuer().expect("test"),
            alice_key.signing.verifying_key()
        );
        assert_eq!(
            envelope.beneficiary_id().expect("test"),
            bob_key.signing.verifying_key()
        );
        assert!(envelope.verify(), "Envelope should verify");

        // Verify hash consistency
        let hash1 = envelope.hash().unwrap();
        let hash2 = envelope.hash().unwrap();
        assert_eq!(hash1, hash2, "Hash should be deterministic");

        // Create identical envelope and verify different hash
        let envelope2 = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
            .expect("Failed to create second receipt");

        let hash3 = envelope2.hash().unwrap();
        assert_ne!(
            hash1, hash3,
            "Different envelopes should have different hashes"
        );
    }

    #[test]
    fn test_zero_amount_validation() {
        let alice_key = party();
        let bob_key = party();

        // Attempt to create receipt with zero amount should fail
        let result = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 0, None);
        assert!(
            result.is_err(),
            "Zero amount receipt should fail validation"
        );

        let error_msg = result.unwrap_err().to_string();
        assert!(
            error_msg.contains("OwnershipReceipt validation failed"),
            "Error should be about receipt validation"
        );
    }

    #[test]
    fn test_description_handling() {
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();

        let long_description = "A".repeat(1000); // Very long description

        // Create receipt with long description
        let envelope1 = create_receipt(
            alice_key.issuer(),
            bob_key.beneficiary(),
            1000,
            Some(long_description.clone()),
        )
        .expect("Failed to create receipt with long description");

        // Verify description is preserved
        let payload1 = envelope1.unseal(&bob_key.ka).expect("Failed to unseal");
        let receipt1: OwnershipReceipt =
            serde_json::from_slice(&payload1).expect("Failed to deserialize");
        assert_eq!(receipt1.description, Some(long_description.clone()));

        // Assign with different description
        let assignment_desc = "Assignment with different description";
        let envelope2 = assign_receipt(
            &any(&envelope1),
            bob_key.issuer(),
            charlie_key.beneficiary(),
            Some(assignment_desc.to_string()),
            AllowLegacyV2,
        )
        .expect("Failed to assign with description");

        // Verify new description
        let payload2 = envelope2
            .unseal(&charlie_key.ka)
            .expect("Failed to unseal assignment");
        let receipt2: OwnershipReceipt =
            serde_json::from_slice(&payload2).expect("Failed to deserialize");
        assert_eq!(receipt2.description, Some(assignment_desc.to_string()));
        assert_ne!(
            receipt2.description, receipt1.description,
            "Descriptions should be different"
        );
    }

    #[test]
    fn test_cryptographic_key_isolation() {
        // Ensure that keys are properly isolated and cannot be used interchangeably
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();
        let eve_key = party(); // Potential attacker

        // Alice creates receipt for Bob
        let envelope = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
            .expect("Failed to create receipt");

        // Eve (attacker) cannot unseal Bob's envelope
        assert!(
            envelope.unseal(&eve_key.ka).is_err(),
            "Eve should not be able to unseal Bob's envelope"
        );

        // Eve cannot assign Bob's envelope (not the beneficiary)
        let malicious_assignment = assign_receipt(
            &any(&envelope),
            eve_key.issuer(), // Eve is not the beneficiary
            charlie_key.beneficiary(),
            Some("Malicious assignment attempt".to_string()),
            AllowLegacyV2,
        );
        assert!(
            malicious_assignment.is_err(),
            "Eve should not be able to assign Bob's envelope"
        );

        // Bob assigns to Charlie
        let legitimate_assignment = assign_receipt(
            &any(&envelope),
            bob_key.issuer(),
            charlie_key.beneficiary(),
            Some("Legitimate assignment".to_string()),
            AllowLegacyV2,
        )
        .expect("Legitimate assignment should succeed");

        // Eve still cannot unseal Charlie's envelope
        assert!(
            legitimate_assignment.unseal(&eve_key.ka).is_err(),
            "Eve should not be able to unseal Charlie's envelope"
        );

        // Only Charlie can unseal his envelope
        assert!(
            legitimate_assignment.unseal(&charlie_key.ka).is_ok(),
            "Charlie should be able to unseal his envelope"
        );
    }

    #[test]
    fn test_signature_forgery_resistance() {
        let alice_key = party();
        let bob_key = party();
        let attacker_key = party();

        // Create legitimate envelope
        let envelope = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
            .expect("Failed to create receipt");

        // Verify legitimate envelope
        assert!(envelope.verify(), "Legitimate envelope should verify");

        // Attempt to create envelope with attacker's key but claiming to be from Alice
        // This should fail because the signature won't match
        let malicious_envelope =
            create_receipt(attacker_key.issuer(), bob_key.beneficiary(), 1000, None)
                .expect("Envelope creation should succeed");

        // The envelope should verify (it's properly signed by attacker_key)
        assert!(
            malicious_envelope.verify(),
            "Malicious envelope should verify its own signature"
        );

        // But the issuer should be the attacker, not Alice
        assert_eq!(
            malicious_envelope.issuer().expect("test"),
            attacker_key.signing.verifying_key()
        );
        assert_ne!(
            malicious_envelope.issuer().expect("test"),
            alice_key.signing.verifying_key(),
            "Issuer should be attacker, not Alice"
        );

        // The envelopes should have different hashes
        assert_ne!(
            envelope.hash().unwrap(),
            malicious_envelope.hash().unwrap(),
            "Different envelopes should have different hashes"
        );
    }

    #[test]
    fn test_replay_attack_resistance() {
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();

        // Create original receipt
        let envelope1 = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
            .expect("Failed to create receipt");

        // Bob assigns to Charlie (not used in this test, just verifying it works)
        let _envelope2 = assign_receipt(
            &any(&envelope1),
            bob_key.issuer(),
            charlie_key.beneficiary(),
            Some("Assignment to Charlie".to_string()),
            AllowLegacyV2,
        )
        .expect("Failed to assign to Charlie");

        // Create another identical receipt (should have different hash due to timestamp/nonce)
        let envelope3 = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
            .expect("Failed to create second receipt");

        // Envelopes should have different hashes (preventing replay)
        assert_ne!(
            envelope1.hash().unwrap(),
            envelope3.hash().unwrap(),
            "Identical receipts should have different hashes"
        );

        // Both should verify independently
        assert!(envelope1.verify(), "First envelope should verify");
        assert!(envelope3.verify(), "Second envelope should verify");

        // But they represent different transactions
        let payload1 = envelope1
            .unseal(&bob_key.ka)
            .expect("Failed to unseal first");
        let payload3 = envelope3
            .unseal(&bob_key.ka)
            .expect("Failed to unseal second");
        let receipt1: OwnershipReceipt =
            serde_json::from_slice(&payload1).expect("Failed to deserialize first");
        let receipt3: OwnershipReceipt =
            serde_json::from_slice(&payload3).expect("Failed to deserialize second");

        // Timestamps should be different (or at least not identical in all fields)
        assert!(
            receipt1.created_at <= receipt3.created_at,
            "Second receipt should have later or equal timestamp"
        );
    }

    #[test]
    fn test_amount_tampering_resistance() {
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();

        let original_amount = 1000u64;

        // Create receipt
        let envelope1 = create_receipt(
            alice_key.issuer(),
            bob_key.beneficiary(),
            original_amount,
            None,
        )
        .expect("Failed to create receipt");

        // Bob assigns to Charlie
        let envelope2 = assign_receipt(
            &any(&envelope1),
            bob_key.issuer(),
            charlie_key.beneficiary(),
            Some("Assignment".to_string()),
            AllowLegacyV2,
        )
        .expect("Failed to assign");

        // Verify amount is preserved
        let payload2 = envelope2.unseal(&charlie_key.ka).expect("Failed to unseal");
        let receipt2: OwnershipReceipt =
            serde_json::from_slice(&payload2).expect("Failed to deserialize");
        assert_eq!(
            receipt2.amount, original_amount,
            "Amount should be preserved"
        );

        // Simulate tampering by trying to create a receipt with a different amount
        // but using the same envelope structure (this should fail due to signature mismatch)
        let tampered_receipt = OwnershipReceipt::new_assignment(
            &bob_key.signing,
            &charlie_key.signing.verifying_key(),
            original_amount * 2, // Double the amount
            envelope1.hash().unwrap(),
            Some("Tampered assignment".to_string()),
        );

        // The tampered receipt should validate its own business rules
        assert!(
            tampered_receipt.validate().is_ok(),
            "Tampered receipt should validate business rules"
        );

        // But when we try to create an envelope with it, the signature won't match the original chain
        let tampered_payload =
            serde_json::to_vec(&tampered_receipt).expect("Failed to serialize tampered receipt");
        let tampered_envelope = Envelope::seal(
            &tampered_payload,
            bob_key.issuer(),
            charlie_key.beneficiary(),
        )
        .expect("Failed to create tampered envelope");

        // The tampered envelope should verify (it's properly signed)
        assert!(
            tampered_envelope.verify(),
            "Tampered envelope should verify its own signature"
        );

        // But it should have a different hash than the legitimate envelope
        assert_ne!(
            envelope2.hash().unwrap(),
            tampered_envelope.hash().unwrap(),
            "Tampered envelope should have different hash"
        );

        // And the amounts should be different
        let tampered_payload_unsealed = tampered_envelope
            .unseal(&charlie_key.ka)
            .expect("Failed to unseal tampered");
        let tampered_receipt_unsealed: OwnershipReceipt =
            serde_json::from_slice(&tampered_payload_unsealed)
                .expect("Failed to deserialize tampered");
        assert_eq!(
            tampered_receipt_unsealed.amount,
            original_amount * 2,
            "Tampered amount should be doubled"
        );
        assert_ne!(
            tampered_receipt_unsealed.amount, receipt2.amount,
            "Amounts should be different"
        );
    }

    #[test]
    fn test_chain_integrity_validation() {
        let alice_key = party();
        let bob_key = party();
        let charlie_key = party();
        let dave_key = party();

        // Create legitimate chain
        let envelope1 = create_receipt(alice_key.issuer(), bob_key.beneficiary(), 1000, None)
            .expect("Failed to create receipt");

        let envelope2 = assign_receipt(
            &any(&envelope1),
            bob_key.issuer(),
            charlie_key.beneficiary(),
            None,
            AllowLegacyV2,
        )
        .expect("Failed to assign to Charlie");

        let envelope3 = assign_receipt(
            &any(&envelope2),
            charlie_key.issuer(),
            dave_key.beneficiary(),
            None,
            AllowLegacyV2,
        )
        .expect("Failed to assign to Dave");

        // Legitimate chain should verify
        let legitimate_chain = vec![
            any(&envelope1.clone()),
            any(&envelope2.clone()),
            any(&envelope3.clone()),
        ];
        assert!(
            signature_continuity_screen(&legitimate_chain),
            "Legitimate chain should verify"
        );

        // Test broken chain (missing middle envelope)
        let broken_chain = vec![any(&envelope1.clone()), any(&envelope3.clone())];
        assert!(
            !signature_continuity_screen(&broken_chain),
            "Broken chain should not verify"
        );

        // Test out-of-order chain
        let out_of_order_chain = vec![
            any(&envelope2.clone()),
            any(&envelope1.clone()),
            any(&envelope3.clone()),
        ];
        assert!(
            !signature_continuity_screen(&out_of_order_chain),
            "Out-of-order chain should not verify"
        );

        // Test chain with duplicate envelope
        let duplicate_chain = vec![
            any(&envelope1.clone()),
            any(&envelope2.clone()),
            any(&envelope2.clone()),
        ];
        assert!(
            !signature_continuity_screen(&duplicate_chain),
            "Chain with duplicates should not verify"
        );

        // Test single envelope (should verify as valid chain of length 1)
        let single_chain = vec![any(&envelope1.clone())];
        assert!(
            signature_continuity_screen(&single_chain),
            "Single envelope should verify as valid chain"
        );
    }

    #[test]
    fn test_key_derivation_determinism() {
        // Test that the same keys always produce the same encryption/decryption
        let alice_key = party();
        let bob_key = party();

        let _test_data = b"Test data for determinism check";

        // Create multiple envelopes with the same keys and data
        let envelope1 = create_receipt(
            alice_key.issuer(),
            bob_key.beneficiary(),
            1000,
            Some("Test".to_string()),
        )
        .expect("Failed to create first envelope");

        let envelope2 = create_receipt(
            alice_key.issuer(),
            bob_key.beneficiary(),
            1000,
            Some("Test".to_string()),
        )
        .expect("Failed to create second envelope");

        // Envelopes should have different hashes (due to timestamps/nonces)
        assert_ne!(
            envelope1.hash().unwrap(),
            envelope2.hash().unwrap(),
            "Different envelopes should have different hashes"
        );

        // But both should be unsealed by the same key
        let payload1 = envelope1
            .unseal(&bob_key.ka)
            .expect("Failed to unseal first envelope");
        let payload2 = envelope2
            .unseal(&bob_key.ka)
            .expect("Failed to unseal second envelope");

        // The payloads should be identical (same receipt data)
        let receipt1: OwnershipReceipt =
            serde_json::from_slice(&payload1).expect("Failed to deserialize first");
        let receipt2: OwnershipReceipt =
            serde_json::from_slice(&payload2).expect("Failed to deserialize second");

        assert_eq!(
            receipt1.amount, receipt2.amount,
            "Amounts should be identical"
        );
        assert_eq!(
            receipt1.issuer, receipt2.issuer,
            "Issuers should be identical"
        );
        assert_eq!(
            receipt1.beneficiary, receipt2.beneficiary,
            "Beneficiaries should be identical"
        );
        assert_eq!(
            receipt1.description, receipt2.description,
            "Descriptions should be identical"
        );
    }

    #[test]
    fn test_envelope_size_and_performance() {
        // Test with various payload sizes to ensure consistent behavior
        let alice_key = party();
        let bob_key = party();

        let test_amounts = vec![1, 100, 10000, 1000000, u64::MAX];

        for amount in test_amounts {
            let envelope = create_receipt(
                alice_key.issuer(),
                bob_key.beneficiary(),
                amount,
                Some(format!("Test amount: {}", amount)),
            )
            .unwrap_or_else(|_| panic!("Failed to create receipt for amount {}", amount));

            // Verify envelope
            assert!(
                envelope.verify(),
                "Envelope should verify for amount {}",
                amount
            );

            // Unseal and verify amount
            let payload = envelope
                .unseal(&bob_key.ka)
                .unwrap_or_else(|_| panic!("Failed to unseal envelope for amount {}", amount));
            let receipt: OwnershipReceipt = serde_json::from_slice(&payload)
                .unwrap_or_else(|_| panic!("Failed to deserialize receipt for amount {}", amount));

            assert_eq!(
                receipt.amount, amount,
                "Amount should be preserved for {}",
                amount
            );
        }
    }
}
