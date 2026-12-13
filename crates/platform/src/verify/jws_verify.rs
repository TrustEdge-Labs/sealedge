//
// Copyright (c) 2025 TRUSTEDGE LABS LLC
// This source code is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Project: sealedge — Privacy and trust at the edge.
//

//! Fail-closed verification of platform-issued JWS (witness and receipt tokens).
//!
//! Closes the three L2 residuals from the security review:
//!
//! * **`iss` pinning** — the payload `iss` claim must equal
//!   [`SERVICE_ISS`]; a token from any other issuer is rejected even when its
//!   signature verifies against a JWKS key.
//! * **`crit` enforcement** (RFC 7515 §4.1.11) — the platform defines no
//!   critical header parameters, so a `crit` header is rejected outright: a
//!   verifier that ignores an extension it does not understand must not accept
//!   the token.
//! * **duplicate-`kid` resolution** — the `kid` must resolve to exactly one key
//!   in the JWKS. A JWKS that lists the same `kid` twice (ambiguous key
//!   selection) fails closed instead of picking one.
//!
//! Also enforced while we are here: `alg` must be exactly `EdDSA` (no algorithm
//! confusion — `none`/`HS256`/case variants are rejected before any key
//! lookup), and the Ed25519 signature covers the ASCII `header.payload`
//! bytes.

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use base64::Engine as _;
use sealedge_core::{Signature, Verifier, VerifyingKey};
use serde_json::Value;

/// The only issuer the platform's JWS verifier accepts (pinned). Shared by
/// the signing path (`signing.rs`) and this verifier so the two cannot drift.
pub const SERVICE_ISS: &str = "sealedge-verify-service";

/// Verify a platform JWS against a JWKS and return its decoded claims.
///
/// The JWKS is expected in the shape `KeyManager::to_jwks()` produces
/// (RFC 8037 OKP Ed25519 keys, `x` = base64url-no-pad public key).
pub fn verify_jws_against_jwks(token: &str, jwks: &Value) -> Result<Value> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        bail!(
            "malformed JWS: expected 3 dot-separated parts, got {}",
            parts.len()
        );
    }
    let (header_b64, payload_b64, sig_b64) = (parts[0], parts[1], parts[2]);
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        bail!("malformed JWS: empty header, payload, or signature segment");
    }

    // ── Header ──
    let header_bytes = BASE64URL
        .decode(header_b64)
        .context("JWS header is not valid base64url")?;
    let header: Value =
        serde_json::from_slice(&header_bytes).context("JWS header is not valid JSON")?;
    let header_obj = header
        .as_object()
        .ok_or_else(|| anyhow!("JWS header must be a JSON object"))?;

    // alg: exact-match EdDSA. Anything else — including "none", symmetric
    // algorithms, or case tricks — is rejected before key lookup.
    let alg = header_obj
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("JWS header has no 'alg'"))?;
    if alg != "EdDSA" {
        bail!("unsupported JWS alg {alg:?}: only EdDSA is accepted");
    }

    // crit: the platform defines no critical extensions; presence fails closed.
    if header_obj.contains_key("crit") {
        bail!("JWS carries a 'crit' header: the platform defines no critical extensions");
    }

    // kid: required, must resolve to exactly one JWKS key.
    let kid = header_obj
        .get("kid")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("JWS header has no 'kid'"))?;

    let verifying_key = resolve_jwks_key(jwks, kid)?;

    // ── Signature over the ASCII "header.payload" bytes ──
    let sig_bytes = BASE64URL
        .decode(sig_b64)
        .context("JWS signature is not valid base64url")?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("JWS signature must be 64 bytes, got {}", sig_bytes.len()))?;
    let signature = Signature::from_bytes(&sig_arr);

    let signing_input = format!("{header_b64}.{payload_b64}");
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| anyhow!("JWS signature verification failed"))?;

    // ── Payload: pin the issuer ──
    let payload_bytes = BASE64URL
        .decode(payload_b64)
        .context("JWS payload is not valid base64url")?;
    let claims: Value =
        serde_json::from_slice(&payload_bytes).context("JWS payload is not valid JSON")?;
    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("JWS payload has no 'iss' claim"))?;
    if iss != SERVICE_ISS {
        bail!("JWS issuer {iss:?} is not the pinned platform issuer");
    }

    Ok(claims)
}

/// Resolve `kid` to exactly one Ed25519 key in the JWKS.
///
/// Duplicate-`kid` resolution fails closed: a JWKS listing the same `kid`
/// more than once is ambiguous and rejected rather than guessed.
fn resolve_jwks_key(jwks: &Value, kid: &str) -> Result<VerifyingKey> {
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("JWKS has no 'keys' array"))?;

    let mut matches: Vec<VerifyingKey> = Vec::new();
    for key in keys {
        let key_kid = match key.get("kid").and_then(Value::as_str) {
            Some(k) => k,
            None => continue,
        };
        if key_kid != kid {
            continue;
        }
        let x = key
            .get("x")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("JWKS key {kid:?} has no 'x' parameter"))?;
        let raw = BASE64URL
            .decode(x)
            .with_context(|| format!("JWKS key {kid:?} 'x' is not valid base64url"))?;
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("JWKS key {kid:?} 'x' must be 32 bytes"))?;
        let vk = VerifyingKey::from_bytes(&arr)
            .with_context(|| format!("JWKS key {kid:?} is not a valid Ed25519 public key"))?;
        matches.push(vk);
    }

    match matches.len() {
        0 => bail!("JWKS contains no key for kid {kid:?}"),
        1 => Ok(matches.remove(0)),
        n => bail!("JWKS lists kid {kid:?} {n} times: ambiguous key selection is rejected"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::jwks::KeyManager;
    use crate::verify::signing::sign_witness_jws;
    use crate::witness::WitnessReceipt;
    use sealedge_core::Signer as _;

    fn temp_km() -> (std::path::PathBuf, KeyManager) {
        let dir = std::env::temp_dir().join(format!(
            "sealedge_jwsverify_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let km = KeyManager::new_with_path(dir.join("k.json").to_str().unwrap()).unwrap();
        (dir, km)
    }

    fn witness_receipt() -> WitnessReceipt {
        WitnessReceipt::build(
            "ed25519:device",
            true,
            1,
            "b3:tip",
            "2026-08-05T00:00:00Z".to_string(),
            None,
            "jti-verify".to_string(),
        )
    }

    #[test]
    fn witness_jws_roundtrips_through_verifier() {
        let (dir, km) = temp_km();
        let jws = sign_witness_jws(&witness_receipt(), &km).unwrap();
        let claims = verify_jws_against_jwks(&jws, &km.to_jwks()).unwrap();
        assert_eq!(claims["iss"], SERVICE_ISS);
        assert_eq!(claims["typ"], "witness");
        assert_eq!(claims["witness"]["tip"], "b3:tip");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let (dir, km) = temp_km();
        let jws = sign_witness_jws(&witness_receipt(), &km).unwrap();
        let parts: Vec<&str> = jws.split('.').collect();
        // Decode, tamper with the witness sequence, re-encode.
        let mut payload: Value =
            serde_json::from_slice(&BASE64URL.decode(parts[1]).unwrap()).unwrap();
        payload["witness"]["sequence"] = json_i64(999);
        let forged_payload = BASE64URL.encode(serde_json::to_vec(&payload).unwrap());
        let forged = format!("{}.{}.{}", parts[0], forged_payload, parts[2]);
        let err = verify_jws_against_jwks(&forged, &km.to_jwks())
            .unwrap_err()
            .to_string();
        assert!(err.contains("signature verification failed"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreign_issuer_is_rejected_even_with_valid_signature() {
        // iss pinning: re-sign with a JWKS key but claim another issuer.
        let (dir, km) = temp_km();
        let jws = sign_witness_jws(&witness_receipt(), &km).unwrap();
        let parts: Vec<&str> = jws.split('.').collect();
        let mut payload: Value =
            serde_json::from_slice(&BASE64URL.decode(parts[1]).unwrap()).unwrap();
        payload["iss"] = Value::String("sealedge-verify-service-evil".to_string());
        let forged_payload = BASE64URL.encode(serde_json::to_vec(&payload).unwrap());

        // Re-sign under the REAL key so only the iss pin can reject it.
        let signing_input = format!("{}.{}", parts[0], forged_payload);
        let sig = km
            .current_signing_key()
            .sign(signing_input.as_bytes())
            .to_bytes();
        let forged = format!("{}.{}", signing_input, BASE64URL.encode(sig));
        let err = verify_jws_against_jwks(&forged, &km.to_jwks())
            .unwrap_err()
            .to_string();
        assert!(err.contains("not the pinned platform issuer"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crit_header_is_rejected() {
        let (dir, km) = temp_km();
        let jws = sign_witness_jws(&witness_receipt(), &km).unwrap();
        let parts: Vec<&str> = jws.split('.').collect();
        let mut header: Value =
            serde_json::from_slice(&BASE64URL.decode(parts[0]).unwrap()).unwrap();
        header["crit"] = serde_json::json!(["exp"]);
        let forged_header = BASE64URL.encode(serde_json::to_vec(&header).unwrap());
        let signing_input = format!("{}.{}", forged_header, parts[1]);
        let sig = km
            .current_signing_key()
            .sign(signing_input.as_bytes())
            .to_bytes();
        let forged = format!("{}.{}", signing_input, BASE64URL.encode(sig));
        let err = verify_jws_against_jwks(&forged, &km.to_jwks())
            .unwrap_err()
            .to_string();
        assert!(err.contains("'crit'"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn algorithm_confusion_is_rejected() {
        let (dir, km) = temp_km();
        let jws = sign_witness_jws(&witness_receipt(), &km).unwrap();
        let parts: Vec<&str> = jws.split('.').collect();
        for bad_alg in ["none", "HS256", "eddsa", "RS256"] {
            let mut header: Value =
                serde_json::from_slice(&BASE64URL.decode(parts[0]).unwrap()).unwrap();
            header["alg"] = Value::String(bad_alg.to_string());
            let forged_header = BASE64URL.encode(serde_json::to_vec(&header).unwrap());
            let forged = format!("{}.{}.{}", forged_header, parts[1], parts[2]);
            let err = verify_jws_against_jwks(&forged, &km.to_jwks())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("unsupported JWS alg"),
                "alg {bad_alg}: got: {err}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_kid_in_jwks_is_rejected() {
        let (dir, km) = temp_km();
        let jws = sign_witness_jws(&witness_receipt(), &km).unwrap();
        // Same key listed twice under the same kid: ambiguous.
        let mut jwks = km.to_jwks();
        let keys = jwks["keys"].as_array().unwrap().clone();
        let mut dup = jwks["keys"].as_array().unwrap().clone();
        dup.push(keys[0].clone());
        jwks["keys"] = Value::Array(dup);
        let err = verify_jws_against_jwks(&jws, &jwks)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ambiguous key selection"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_kid_is_rejected() {
        let (dir, km) = temp_km();
        let jws = sign_witness_jws(&witness_receipt(), &km).unwrap();
        let mut jwks = km.to_jwks();
        jwks["keys"][0]["kid"] = Value::String("key_other".to_string());
        let err = verify_jws_against_jwks(&jws, &jwks)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no key for kid"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn json_i64(v: i64) -> Value {
        Value::Number(serde_json::Number::from(v))
    }
}
