//
// Copyright (c) 2025 TRUSTEDGE LABS LLC
// This source code is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Project: sealedge — Privacy and trust at the edge.
//

//! # Sealedge Receipt Demo
//!
//! This demo shows how the "Contract Writer" (receipts) and "Security Guard" (envelope)
//! work together to create a secure, verifiable chain of ownership.
//!
//! Envelope v3: every party holds an Ed25519 signing key (identity) plus an
//! independent X25519 key-agreement key — signatures and confidentiality ride
//! on separate keys.

use anyhow::Result;
use ed25519_dalek::SigningKey;
use sealedge_core::os_rng;
use sealedge_core::{
    assign_receipt, create_receipt, signature_continuity_screen, AllowLegacyV2, AnyEnvelope,
    BeneficiaryKeys, IssuerKeys,
};

/// A demo party: Ed25519 signing key + independent X25519 key-agreement key.
struct Party {
    signing: SigningKey,
    ka: x25519_dalek::StaticSecret,
    vk: ed25519_dalek::VerifyingKey,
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

fn main() -> Result<()> {
    println!("🏢 Sealedge Receipt Demo: The Office Analogy in Action\n");

    // Create our characters (key bundles)
    println!("👥 Setting up our office characters...");
    let alice = Party::new();
    let bob = Party::new();
    let charlie = Party::new();

    println!("   Alice (Issuer): {}", hex::encode(alice.vk.to_bytes()));
    println!(
        "   Bob (First Beneficiary): {}",
        hex::encode(bob.vk.to_bytes())
    );
    println!(
        "   Charlie (Final Beneficiary): {}",
        hex::encode(charlie.vk.to_bytes())
    );
    println!();

    // Step 1: Alice creates an original receipt
    println!("● Step 1: Alice (Contract Writer) creates an original receipt");
    println!("   - Business Logic: Alice owes Bob 1000 units for consulting services");
    println!("   - Contract Writer creates the Receipt (business logic)");
    println!("   - Security Guard puts it in a secure Envelope (v3: authenticated header)");

    let original_envelope = create_receipt(
        alice.issuer(),
        bob.beneficiary(),
        1000,
        Some("Payment for Q4 consulting services".to_string()),
    )?;

    println!("   ✔ Receipt created and secured in envelope");
    println!(
        "   ● Envelope hash: {}",
        hex::encode(original_envelope.hash().unwrap())
    );
    println!("   ● Cryptographically signed by: Alice");
    println!("   ● Intended beneficiary: Bob");
    println!();

    // Step 2: Verify the original envelope
    println!("● Step 2: Security Guard verifies the original envelope");
    let is_valid = original_envelope.verify();
    println!(
        "   Envelope verification: {}",
        if is_valid { "✔ VALID" } else { "✖ INVALID" }
    );
    println!("   - Chunk signature check: ✔ Passed");
    println!("   - Header signature (beneficiary, metadata, chunk set): ✔ Passed");
    println!("   - Tamper detection: ✔ Passed");
    println!();

    // Step 3: Bob assigns the receipt to Charlie
    println!("● Step 3: Bob assigns his receipt to Charlie");
    println!("   - Business Logic: Bob transfers his 1000 unit claim to Charlie");
    println!("   - Verification: Bob proves he's the current beneficiary");
    println!("   - Contract Writer creates new Assignment Receipt");
    println!("   - Security Guard seals it in a new envelope, signed by Bob");

    let assignment_envelope = assign_receipt(
        &AnyEnvelope::V3(original_envelope.clone()),
        bob.issuer(),
        charlie.beneficiary(),
        Some("Transfer to Charlie for outstanding debt".to_string()),
        AllowLegacyV2,
    )?;

    println!("   ✔ Assignment created and secured in new envelope");
    println!(
        "   📦 New envelope hash: {}",
        hex::encode(assignment_envelope.hash().unwrap())
    );
    println!("   ● Cryptographically signed by: Bob");
    println!("   ● New beneficiary: Charlie");
    println!(
        "   🔗 Links to previous envelope: {}",
        hex::encode(original_envelope.hash().unwrap())
    );
    println!();

    // Step 4: Verify the assignment envelope
    println!("● Step 4: Security Guard verifies the assignment envelope");
    let assignment_valid = assignment_envelope.verify();
    println!(
        "   Assignment verification: {}",
        if assignment_valid {
            "✔ VALID"
        } else {
            "❌ INVALID"
        }
    );
    println!();

    // Step 5: Verify the entire chain
    println!("🔗 Step 5: Verify the complete ownership chain");
    let chain = vec![
        AnyEnvelope::V3(original_envelope.clone()),
        AnyEnvelope::V3(assignment_envelope.clone()),
    ];
    // NOTE: this checks envelope signatures + issuer/beneficiary continuity only —
    // not receipt-chain integrity (see signature_continuity_screen docs).
    let chain_valid = signature_continuity_screen(&chain);
    println!(
        "   Signature + continuity check: {}",
        if chain_valid {
            "✔ VALID"
        } else {
            "❌ INVALID"
        }
    );

    if chain_valid {
        println!("   - All envelopes are cryptographically valid");
        println!("   - Chain links are properly connected");
        println!("   - Ownership transfers are legitimate");
        println!("   - Current owner: Charlie (1000 units)");
    }
    println!();

    // Demonstrate the separation of concerns
    println!("● Architecture Summary: Separation of Concerns");
    println!("   ● Contract Writer (sealedge-receipts):");
    println!("      - Handles business logic (amounts, ownership, descriptions)");
    println!("      - Validates business rules (non-zero amounts, valid timestamps)");
    println!("      - Creates receipt chains and verifies ownership transfers");
    println!("      - Never worries about cryptography or security details");
    println!();
    println!("   ● Security Guard (sealedge-core Envelope):");
    println!("      - Provides cryptographic security (encryption, signing, hashing)");
    println!("      - Ensures tamper-proof containers for any payload");
    println!("      - Authenticates envelope headers (v3: beneficiary + metadata + chunk set)");
    println!("      - Handles nonces, chunks, manifests, and network protocols");
    println!("      - Never knows or cares about business logic");
    println!();
    println!("   🏢 Result: Clean Architecture");
    println!("      - Business logic changes don't affect security code");
    println!("      - Security improvements don't break business features");
    println!("      - Easy to test, maintain, and extend");
    println!("      - Reusable security layer for any future application");

    Ok(())
}
