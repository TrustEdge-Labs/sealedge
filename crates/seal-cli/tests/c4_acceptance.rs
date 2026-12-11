//
// Copyright (c) 2025 TRUSTEDGE LABS LLC
// This source code is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Project: sealedge — Privacy and trust at the edge.
//

//! C4 end-to-end acceptance tests: dual-key keygen, per-archive CEK with HPKE
//! recipient wrapping, recipient-model unwrap, sign-only mode, and seed-mode
//! determinism (M2). Exercises the real `seal` binary against the 0.2.0 format.

// `cargo_bin` is deprecated in assert_cmd 2.x but its replacement isn't stable
// across the versions we support; the legacy suite allows it the same way.
#![allow(deprecated)]

use assert_cmd::prelude::*;
use predicates::boolean::PredicateBooleanExt;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn seal() -> Command {
    Command::cargo_bin("seal").expect("seal binary")
}

/// Generate an unencrypted V2 key bundle at `dir/<name>.key` (+ `.pub`) and
/// return `(ed25519_pub, x25519_pub)`.
fn keygen(dir: &Path, name: &str) -> (String, String) {
    let key = dir.join(format!("{name}.key"));
    let pubp = dir.join(format!("{name}.pub"));
    seal()
        .args([
            "keygen",
            "--unencrypted",
            "--out-key",
            key.to_str().unwrap(),
            "--out-pub",
            pubp.to_str().unwrap(),
        ])
        .assert()
        .success();
    let pub_contents = fs::read_to_string(&pubp).unwrap();
    let ed = pub_contents
        .lines()
        .find(|l| l.starts_with("ed25519:"))
        .expect("ed25519 line")
        .to_string();
    let x = pub_contents
        .lines()
        .find(|l| l.starts_with("x25519:"))
        .expect("x25519 line")
        .to_string();
    (ed, x)
}

#[test]
fn c4_roundtrip_device_and_auditor_recipient() {
    let dir = TempDir::new().unwrap();
    let (dev_ed, _dev_x) = keygen(dir.path(), "device");
    let (_aud_ed, aud_x) = keygen(dir.path(), "auditor");

    let input = dir.path().join("input.bin");
    let payload = b"the quick brown fox jumps over the lazy dog, repeatedly.".repeat(200);
    fs::write(&input, &payload).unwrap();

    let archive = dir.path().join("clip.seal");
    seal()
        .args([
            "wrap",
            "--unencrypted",
            "--in",
            input.to_str().unwrap(),
            "--out",
            archive.to_str().unwrap(),
            "--device-key",
            dir.path().join("device.key").to_str().unwrap(),
            "--recipient",
            &aud_x,
        ])
        .assert()
        .success();

    // Manifest must be 0.2.0 with an encryption block naming both recipients.
    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(archive.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["trst_version"], "0.2.0");
    assert!(manifest["device"]["key_agreement_public"]
        .as_str()
        .unwrap()
        .starts_with("x25519:"));
    let recips = manifest["encryption"]["recipients"].as_array().unwrap();
    assert_eq!(recips.len(), 2, "device + auditor");

    // Verify (public key only).
    seal()
        .args(["verify", archive.to_str().unwrap(), "--device-pub", &dev_ed])
        .assert()
        .success();

    // Unwrap as the DEVICE — pinned to the expected signer (M1 default).
    let out_dev = dir.path().join("out_dev.bin");
    seal()
        .args([
            "unwrap",
            archive.to_str().unwrap(),
            "--unencrypted",
            "--device-key",
            dir.path().join("device.key").to_str().unwrap(),
            "--device-pub",
            &dev_ed,
            "--out",
            out_dev.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert_eq!(fs::read(&out_dev).unwrap(), payload);

    // Unwrap as the AUDITOR — the whole point of C4: a recipient reads content
    // with its OWN key, never the device's signing key. The auditor still pins
    // the device's signing key as the expected signer.
    let out_aud = dir.path().join("out_aud.bin");
    seal()
        .args([
            "unwrap",
            archive.to_str().unwrap(),
            "--unencrypted",
            "--device-key",
            dir.path().join("auditor.key").to_str().unwrap(),
            "--device-pub",
            &dev_ed,
            "--out",
            out_aud.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert_eq!(fs::read(&out_aud).unwrap(), payload);
}

#[test]
fn c4_non_recipient_cannot_unwrap() {
    let dir = TempDir::new().unwrap();
    keygen(dir.path(), "device");
    let (_s_ed, _s_x) = keygen(dir.path(), "stranger");

    let input = dir.path().join("input.bin");
    fs::write(&input, b"secret payload").unwrap();
    let archive = dir.path().join("clip.seal");
    seal()
        .args([
            "wrap",
            "--unencrypted",
            "--in",
            input.to_str().unwrap(),
            "--out",
            archive.to_str().unwrap(),
            "--device-key",
            dir.path().join("device.key").to_str().unwrap(),
        ])
        .assert()
        .success();

    // A key that is not a recipient must fail to unwrap. --allow-unpinned gets
    // past the M1 signer-pin gate so this still exercises the recipient check.
    let out = dir.path().join("out.bin");
    seal()
        .args([
            "unwrap",
            archive.to_str().unwrap(),
            "--unencrypted",
            "--allow-unpinned",
            "--device-key",
            dir.path().join("stranger.key").to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .assert()
        .failure();
}

#[test]
fn c4_unwrap_device_pub_pin() {
    // N3: --device-pub pins the expected signer; a wrong one fails, the right one works.
    let dir = TempDir::new().unwrap();
    let (dev_ed, _dev_x) = keygen(dir.path(), "device");
    let (other_ed, _other_x) = keygen(dir.path(), "other");

    let input = dir.path().join("input.bin");
    fs::write(&input, b"pinned unwrap").unwrap();
    let archive = dir.path().join("clip.seal");
    seal()
        .args([
            "wrap",
            "--unencrypted",
            "--in",
            input.to_str().unwrap(),
            "--out",
            archive.to_str().unwrap(),
            "--device-key",
            dir.path().join("device.key").to_str().unwrap(),
        ])
        .assert()
        .success();

    let base = |out: &str| {
        let mut c = seal();
        c.args([
            "unwrap",
            archive.to_str().unwrap(),
            "--unencrypted",
            "--device-key",
            dir.path().join("device.key").to_str().unwrap(),
            "--out",
            dir.path().join(out).to_str().unwrap(),
        ]);
        c
    };

    // M1: with no pin and no --allow-unpinned, unwrap must refuse up front.
    base("nopin.bin").assert().failure().stderr(
        predicates::str::contains("--device-pub")
            .and(predicates::str::contains("--allow-unpinned")),
    );

    // Wrong expected signer → fail closed.
    base("wrong.bin")
        .args(["--device-pub", &other_ed])
        .assert()
        .failure();
    // Correct expected signer → success.
    base("ok.bin")
        .args(["--device-pub", &dev_ed])
        .assert()
        .success();
    // --allow-unpinned proceeds but warns that authenticity is NOT established.
    base("unpinned.bin")
        .args(["--allow-unpinned"])
        .assert()
        .success()
        .stderr(predicates::str::contains("does NOT establish"));
}

#[test]
fn c4_seed_mode_is_byte_deterministic() {
    let dir = TempDir::new().unwrap();
    keygen(dir.path(), "device");

    let input = dir.path().join("input.bin");
    fs::write(&input, b"deterministic content for M2").unwrap();

    let wrap = |out: &Path| {
        seal()
            .args([
                "wrap",
                "--unencrypted",
                "--seed",
                "42",
                "--in",
                input.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
                "--device-key",
                dir.path().join("device.key").to_str().unwrap(),
            ])
            .assert()
            .success();
    };
    let a = dir.path().join("a.seal");
    let b = dir.path().join("b.seal");
    wrap(&a);
    wrap(&b);

    // Same seed + same key + same input ⇒ byte-identical manifest (M2): CEK,
    // chunk nonces, and HPKE ephemerals are all seeded, so the signature matches.
    assert_eq!(
        fs::read(a.join("manifest.json")).unwrap(),
        fs::read(b.join("manifest.json")).unwrap(),
        "seeded wrap must be byte-deterministic"
    );
}

/// H1: the seeded RNG is content-bound. Two DIFFERENT inputs wrapped with the
/// same seed share the per-index nonce stream (that is inherent to seeded mode)
/// but must derive DIFFERENT CEKs and HPKE ephemerals — otherwise the shared
/// nonce stream would be a two-time pad across the two plaintexts.
#[test]
fn c4_seed_mode_distinct_inputs_derive_distinct_keys() {
    let dir = TempDir::new().unwrap();
    let (dev_ed, _dev_x) = keygen(dir.path(), "device");

    let input_a = dir.path().join("a.bin");
    let input_b = dir.path().join("b.bin");
    fs::write(&input_a, b"content A - sensor capture payload").unwrap();
    fs::write(&input_b, b"content B - a DIFFERENT sensor payload").unwrap();

    let wrap = |input: &Path, out: &Path| {
        seal()
            .args([
                "wrap",
                "--unencrypted",
                "--seed",
                "42",
                "--in",
                input.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
                "--device-key",
                dir.path().join("device.key").to_str().unwrap(),
            ])
            .assert()
            .success();
    };
    let arch_a = dir.path().join("a.seal");
    let arch_b = dir.path().join("b.seal");
    wrap(&input_a, &arch_a);
    wrap(&input_b, &arch_b);

    // Both archives must verify against the device key.
    for arch in [&arch_a, &arch_b] {
        seal()
            .args(["verify", arch.to_str().unwrap(), "--device-pub", &dev_ed])
            .assert()
            .success();
    }

    // Same seed ⇒ same per-chunk nonce (stored as the first 24 bytes of the
    // chunk file) — this is the hazard condition.
    let chunk_a = fs::read(arch_a.join("chunks/00000.bin")).unwrap();
    let chunk_b = fs::read(arch_b.join("chunks/00000.bin")).unwrap();
    assert_eq!(
        &chunk_a[..24],
        &chunk_b[..24],
        "same seed must reproduce the same nonce stream (hazard condition)"
    );
    // …but the ciphertexts must differ: the content-bound CEKs differ, so the
    // shared nonce stream is never a two-time pad across distinct plaintexts.
    assert_ne!(
        &chunk_a[24..],
        &chunk_b[24..],
        "distinct inputs under the same seed MUST derive distinct CEKs (H1)"
    );

    // The HPKE ephemerals must differ too — a reused ephemeral wrapping two
    // different CEKs to the same recipient would leak their XOR.
    let enc_of = |arch: &Path| -> String {
        let m: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(arch.join("manifest.json")).unwrap()).unwrap();
        m["encryption"]["recipients"][0]["enc"]
            .as_str()
            .expect("enc")
            .to_string()
    };
    assert_ne!(
        enc_of(&arch_a),
        enc_of(&arch_b),
        "distinct inputs under the same seed MUST derive distinct HPKE ephemerals (H1)"
    );
}

/// H1 (review finding 1): the seeded RNG is ALSO bound to the chunk size. The
/// same file wrapped under the same seed but different --chunk-size values
/// maps DIFFERENT byte ranges onto the same per-index nonce stream — sharing a
/// CEK there would be a two-time pad even with identical file content. The
/// chunk-size binding must make the ciphertexts (not just the manifests) differ.
#[test]
fn c4_seed_mode_distinct_chunk_sizes_derive_distinct_keys() {
    let dir = TempDir::new().unwrap();
    let (dev_ed, _dev_x) = keygen(dir.path(), "device");

    // 300 bytes: three 100-byte chunks vs two chunks (200 + 100). Chunk index 0
    // covers file[0..100] in one archive and file[0..200] in the other — a shared
    // START of plaintext. Under a shared CEK the same keystream would make one
    // ciphertext a strict prefix of the other; distinct CEKs break that.
    let input = dir.path().join("input.bin");
    fs::write(&input, [0x41u8; 300]).unwrap();

    let wrap = |chunk_size: &str, out: &Path| {
        seal()
            .args([
                "wrap",
                "--unencrypted",
                "--seed",
                "42",
                "--chunk-size",
                chunk_size,
                "--in",
                input.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
                "--device-key",
                dir.path().join("device.key").to_str().unwrap(),
            ])
            .assert()
            .success();
    };
    let arch_a = dir.path().join("a.seal");
    let arch_b = dir.path().join("b.seal");
    wrap("100", &arch_a);
    wrap("200", &arch_b);

    // Both archives must verify against the device key.
    for arch in [&arch_a, &arch_b] {
        seal()
            .args(["verify", arch.to_str().unwrap(), "--device-pub", &dev_ed])
            .assert()
            .success();
    }

    // Same seed ⇒ same per-index nonce prefix (the hazard condition) …
    let chunk_a = fs::read(arch_a.join("chunks/00000.bin")).unwrap();
    let chunk_b = fs::read(arch_b.join("chunks/00000.bin")).unwrap();
    assert_eq!(
        &chunk_a[..24],
        &chunk_b[..24],
        "same seed must reproduce the same nonce stream (hazard condition)"
    );
    // …but the ciphertexts must not share a keystream: chunk 0 of archive A is a
    // plaintext-prefix of chunk 0 of archive B, so under one shared CEK the
    // shorter ciphertext would be a strict byte-prefix of the longer one. The
    // chunk-size-bound CEKs must break that prefix property (review finding 1).
    assert!(
        !chunk_b[24..].starts_with(&chunk_a[24..]),
        "same content prefix under the same seed but different chunk sizes MUST \
         NOT share a keystream — a shared CEK would make one ciphertext a prefix \
         of the other (review finding 1)"
    );

    // And the HPKE ephemerals must differ too.
    let enc_of = |arch: &Path| -> String {
        let m: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(arch.join("manifest.json")).unwrap()).unwrap();
        m["encryption"]["recipients"][0]["enc"]
            .as_str()
            .expect("enc")
            .to_string()
    };
    assert_ne!(
        enc_of(&arch_a),
        enc_of(&arch_b),
        "different chunk sizes under the same seed MUST derive distinct HPKE ephemerals"
    );
}

/// H1: seeded mode re-reads the input, so a non-regular file must be refused
/// with the explicit seekable-input error (not a confusing later failure).
#[cfg(unix)]
#[test]
fn c4_seed_mode_refuses_nonseekable_input() {
    let dir = TempDir::new().unwrap();
    keygen(dir.path(), "device");

    // A directory is a non-regular, non-seekable "input": metadata reports a
    // nonzero length on Unix, so the empty-file guard does not fire first.
    let input = dir.path().join("a_directory");
    fs::create_dir(&input).unwrap();
    let out = dir.path().join("out.seal");
    seal()
        .args([
            "wrap",
            "--unencrypted",
            "--seed",
            "42",
            "--in",
            input.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--device-key",
            dir.path().join("device.key").to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(predicates::str::contains("seekable"));
}

#[test]
fn c4_sign_only_mode() {
    let dir = TempDir::new().unwrap();
    let (dev_ed, _dev_x) = keygen(dir.path(), "device");

    let input = dir.path().join("input.bin");
    let payload = b"signed but not encrypted".to_vec();
    fs::write(&input, &payload).unwrap();
    let archive = dir.path().join("clip.seal");
    seal()
        .args([
            "wrap",
            "--unencrypted",
            "--sign-only",
            "--in",
            input.to_str().unwrap(),
            "--out",
            archive.to_str().unwrap(),
            "--device-key",
            dir.path().join("device.key").to_str().unwrap(),
        ])
        .assert()
        .success();

    // Sign-only ⇒ no encryption block; verify still passes.
    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(archive.join("manifest.json")).unwrap()).unwrap();
    assert!(manifest.get("encryption").is_none() || manifest["encryption"].is_null());
    seal()
        .args(["verify", archive.to_str().unwrap(), "--device-pub", &dev_ed])
        .assert()
        .success();

    // Unwrap returns the plaintext directly (pinned to the expected signer).
    let out = dir.path().join("out.bin");
    seal()
        .args([
            "unwrap",
            archive.to_str().unwrap(),
            "--unencrypted",
            "--device-key",
            dir.path().join("device.key").to_str().unwrap(),
            "--device-pub",
            &dev_ed,
            "--out",
            out.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert_eq!(fs::read(&out).unwrap(), payload);
}
