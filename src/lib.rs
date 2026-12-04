use vault_core::bindings;
use vault_core::bindings::client_ops;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn to_js<T>(r: Result<T, String>) -> Result<T, JsError> {
    r.map_err(|e| JsError::new(&e))
}

fn to_js_val(r: Result<JsValue, String>) -> Result<JsValue, JsError> {
    r.map_err(|e| JsError::new(&e))
}

fn json_to_js(val: &impl serde::Serialize) -> Result<JsValue, String> {
    serde_wasm_bindgen::to_value(val).map_err(|e| e.to_string())
}

/// Drain a `Zeroizing<Vec<u8>>` into a plain `Vec<u8>` for FFI marshaling.
///
/// `wasm-bindgen` rejects `Zeroizing<Vec<u8>>` as a return type, so the
/// non-zeroizing `Vec<u8>` is unavoidable at the JS boundary. Keeping the
/// bytes inside a `Zeroizing` wrapper through `bindings::*_impl`'s return
/// keeps key returns typed consistently with the rest of vault-core and
/// closes the small drop window between the impl returning and the FFI
/// marshal. wasm-bindgen still copies the bytes into JS-managed linear
/// memory where they live until GC — see #136 layer 2.
fn drain(mut z: Zeroizing<Vec<u8>>) -> Vec<u8> {
    std::mem::take(&mut *z)
}

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn derive_key(password: &str, salt: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::derive_key_impl(password, salt).map(drain))
}

#[wasm_bindgen]
pub fn derive_key_legacy(password: &str, salt: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::derive_key_legacy_impl(password, salt).map(drain))
}

#[wasm_bindgen]
pub fn derive_subkey(master_key: &[u8], info: &str) -> Result<Vec<u8>, JsError> {
    to_js(bindings::derive_subkey_impl(master_key, info).map(drain))
}

#[wasm_bindgen]
pub fn derive_subkey_salted(
    master_key: &[u8],
    salt: &[u8],
    info: &str,
) -> Result<Vec<u8>, JsError> {
    to_js(bindings::derive_subkey_salted_impl(master_key, salt, info).map(drain))
}

/// Derive API key wrapping_key and auth_key from a 32-byte secret.
/// Returns {wrapping_key: Vec<u8>, auth_key: Vec<u8>}.
#[wasm_bindgen]
pub fn derive_api_key_keys(secret: &[u8]) -> Result<JsValue, JsError> {
    let (wk, ak) = to_js(bindings::derive_api_key_keys_impl(secret))?;
    to_js_val(json_to_js(&serde_json::json!({
        "wrapping_key": drain(wk),
        "auth_key": drain(ak),
    })))
}

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn generate_keypair() -> Result<JsValue, JsError> {
    let (private_key, public_key) = bindings::generate_keypair_impl();
    to_js_val(json_to_js(&serde_json::json!({
        "private_key": drain(private_key),
        "public_key": public_key,
    })))
}

#[wasm_bindgen]
pub fn generate_random_key() -> Vec<u8> {
    drain(bindings::generate_random_key_impl())
}

// ---------------------------------------------------------------------------
// Symmetric encryption
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn decrypt(key: &[u8], ciphertext: &[u8], nonce: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::decrypt_impl(key, ciphertext, nonce).map(drain))
}

#[wasm_bindgen]
pub fn encrypt_v1(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<JsValue, JsError> {
    let (ciphertext, nonce) = to_js(bindings::encrypt_v1_impl(key, plaintext, aad))?;
    to_js_val(json_to_js(&serde_json::json!({
        "ciphertext": ciphertext,
        "nonce": nonce,
    })))
}

#[wasm_bindgen]
pub fn decrypt_auto(
    key: &[u8],
    ciphertext: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, JsError> {
    to_js(bindings::decrypt_auto_impl(key, ciphertext, nonce, aad).map(drain))
}

// ---------------------------------------------------------------------------
// Asymmetric key unwrap (V0). The V0 wrap binding was removed in #178; the
// last vault-ui caller (`grantItemToApiKey`) now uses
// `wrap_key_for_recipient_v1`. V0 unwrap stays so legacy
// `api_key_grants` rows with `format_version = 0` remain readable.
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn unwrap_key(
    privkey: &[u8],
    ephemeral_pub: &[u8],
    wrapped: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, JsError> {
    to_js(bindings::unwrap_key_impl(privkey, ephemeral_pub, wrapped, nonce).map(drain))
}

// ---------------------------------------------------------------------------
// Asymmetric key wrapping (V1)
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn wrap_key_for_recipient_v1(
    item_key: &[u8],
    recipient_pubkey: &[u8],
) -> Result<JsValue, JsError> {
    let (wrapped_key, ephemeral_pubkey, nonce) = to_js(bindings::wrap_key_for_recipient_v1_impl(
        item_key,
        recipient_pubkey,
    ))?;
    to_js_val(json_to_js(&serde_json::json!({
        "wrapped_key": wrapped_key,
        "ephemeral_pubkey": ephemeral_pubkey,
        "nonce": nonce,
    })))
}

#[wasm_bindgen]
pub fn unwrap_key_v1(
    privkey: &[u8],
    ephemeral_pub: &[u8],
    wrapped: &[u8],
    nonce: &[u8],
    recipient_pubkey: &[u8],
) -> Result<Vec<u8>, JsError> {
    to_js(
        bindings::unwrap_key_v1_impl(privkey, ephemeral_pub, wrapped, nonce, recipient_pubkey)
            .map(drain),
    )
}

// ---------------------------------------------------------------------------
// RSA-OAEP recipient (#297)
// ---------------------------------------------------------------------------

/// Wrap a 32-byte item key to an RSA-OAEP recipient whose private key lives in
/// a KMS or HSM. `recipient_spki_der` is the recipient's SubjectPublicKeyInfo
/// DER (RSA-3072 to RSA-4096). Returns the OAEP ciphertext (SHA-256, MGF1
/// SHA-256, empty label), one modulus long. Web Crypto `RSA-OAEP` with
/// `hash: "SHA-256"` produces the same format.
#[wasm_bindgen]
pub fn wrap_key_for_recipient_rsa_oaep(
    item_key: &[u8],
    recipient_spki_der: &[u8],
) -> Result<Vec<u8>, JsError> {
    to_js(bindings::wrap_key_for_recipient_rsa_oaep_impl(
        item_key,
        recipient_spki_der,
    ))
}

// ---------------------------------------------------------------------------
// Grant key wrapping
// ---------------------------------------------------------------------------

/// Wrap an item key for a grant recipient (V1 key-bound).
/// Returns {grant_wrapped_key: nonce||ciphertext, ephemeral_pubkey: 32 bytes}.
#[wasm_bindgen]
pub fn wrap_key_for_grant(item_key: &[u8], recipient_pubkey: &[u8]) -> Result<JsValue, JsError> {
    let (gwk, ep) = to_js(bindings::wrap_key_for_grant_impl(
        item_key,
        recipient_pubkey,
    ))?;
    to_js_val(json_to_js(&serde_json::json!({
        "grant_wrapped_key": gwk,
        "ephemeral_pubkey": ep,
    })))
}

/// Unwrap a grant-format wrapped key (nonce||ciphertext). Auto-detects V0/V1.
#[wasm_bindgen]
pub fn unwrap_grant_key(
    privkey: &[u8],
    ephemeral_pub: &[u8],
    grant_wrapped_key: &[u8],
    recipient_pubkey: &[u8],
) -> Result<Vec<u8>, JsError> {
    to_js(
        bindings::unwrap_grant_key_impl(
            privkey,
            ephemeral_pub,
            grant_wrapped_key,
            recipient_pubkey,
        )
        .map(drain),
    )
}

// ---------------------------------------------------------------------------
// X-Wing key wrapping (#299, SPECIFICATION.md §7.10)
// ---------------------------------------------------------------------------
//
// `context_kind` is `grant`, `will` or `inbox`, and `context_id` the grant's
// target ID, the will owner's user ID or the inbox ID. A wrapped key opens
// only under the context it was wrapped with.

/// The X-Wing public key to publish for a master key: 1,216 bytes.
#[wasm_bindgen]
pub fn xwing_public_key(master_key: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::xwing_public_key_impl(master_key))
}

/// Wrap an item key to an X-Wing public key.
/// Returns {kem_ciphertext: 1,120 bytes, wrapped_key: nonce||ciphertext}.
#[wasm_bindgen]
pub fn wrap_key_xwing(
    item_key: &[u8],
    recipient_pubkey: &[u8],
    context_kind: &str,
    context_id: &str,
) -> Result<JsValue, JsError> {
    let (ct, wk) = to_js(bindings::wrap_key_xwing_impl(
        item_key,
        recipient_pubkey,
        context_kind,
        context_id,
    ))?;
    to_js_val(json_to_js(&serde_json::json!({
        "kem_ciphertext": ct,
        "wrapped_key": wk,
    })))
}

/// Unwrap an X-Wing wrapped item key with the recipient's master key.
#[wasm_bindgen]
pub fn unwrap_key_xwing(
    master_key: &[u8],
    kem_ciphertext: &[u8],
    wrapped_key: &[u8],
    context_kind: &str,
    context_id: &str,
) -> Result<Vec<u8>, JsError> {
    to_js(
        bindings::unwrap_key_xwing_impl(
            master_key,
            kem_ciphertext,
            wrapped_key,
            context_kind,
            context_id,
        )
        .map(drain),
    )
}

/// Wrap a grant to an X-Wing public key with one encapsulation: the main key
/// (item key or collection key) and the grant's other keys.
/// `sub_keys` is `[{label: "file" | "item" | "item-file", item_id?, key}]`.
/// Returns {kem_ciphertext, wrapped_key, sub_keys: [wrapped, ...]} with the
/// sub-keys in the order given.
#[wasm_bindgen]
pub fn wrap_grant_xwing(
    main_key: &[u8],
    recipient_pubkey: &[u8],
    target_id: &str,
    sub_keys: JsValue,
) -> Result<JsValue, JsError> {
    let entries: Vec<bindings::GrantSubKeyEntry> = if sub_keys.is_undefined() || sub_keys.is_null()
    {
        Vec::new()
    } else {
        serde_wasm_bindgen::from_value(sub_keys).map_err(|e| JsError::new(&e.to_string()))?
    };
    let (ct, wk, subs) = to_js(bindings::wrap_grant_xwing_impl(
        main_key,
        recipient_pubkey,
        target_id,
        &entries,
    ))?;
    to_js_val(json_to_js(&serde_json::json!({
        "kem_ciphertext": ct,
        "wrapped_key": wk,
        "sub_keys": subs,
    })))
}

/// Open an X-Wing grant with the recipient's master key. `sub_keys` is
/// `[{label, item_id?, key: wrapped}]`. Returns {main_key, sub_keys: [key,
/// ...]} in the order given; throws if any key fails to open.
#[wasm_bindgen]
pub fn unwrap_grant_xwing(
    master_key: &[u8],
    kem_ciphertext: &[u8],
    wrapped_key: &[u8],
    target_id: &str,
    sub_keys: JsValue,
) -> Result<JsValue, JsError> {
    let entries: Vec<bindings::GrantSubKeyEntry> = if sub_keys.is_undefined() || sub_keys.is_null()
    {
        Vec::new()
    } else {
        serde_wasm_bindgen::from_value(sub_keys).map_err(|e| JsError::new(&e.to_string()))?
    };
    let (main, subs) = to_js(bindings::unwrap_grant_xwing_impl(
        master_key,
        kem_ciphertext,
        wrapped_key,
        target_id,
        &entries,
    ))?;
    let subs: Vec<Vec<u8>> = subs.into_iter().map(drain).collect();
    to_js_val(json_to_js(&serde_json::json!({
        "main_key": drain(main),
        "sub_keys": subs,
    })))
}

// ---------------------------------------------------------------------------
// Symmetric key wrapping / private key decryption
// ---------------------------------------------------------------------------

/// Wrap a 32-byte key (e.g. API key private key) with a wrapping key.
/// Returns nonce(24) || ciphertext as a single byte array.
#[wasm_bindgen]
pub fn wrap_key_symmetric(wrapping_key: &[u8], key_to_wrap: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::wrap_key_symmetric_impl(wrapping_key, key_to_wrap))
}

/// Decrypt a user's private key from stored format (nonce(24) || ciphertext).
#[wasm_bindgen]
pub fn decrypt_private_key(
    enc_key: &[u8],
    encrypted_private_key: &[u8],
) -> Result<Vec<u8>, JsError> {
    to_js(bindings::decrypt_private_key_impl(enc_key, encrypted_private_key).map(drain))
}

// ---------------------------------------------------------------------------
// Claim secret
// ---------------------------------------------------------------------------

/// Encrypt a 32-byte link secret with a claim key using AES-256-GCM.
/// Returns iv(12) || ciphertext. Compatible with SubtleCrypto AES-GCM.
#[wasm_bindgen]
pub fn encrypt_claim_secret(claim_key: &[u8], link_secret: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::encrypt_claim_secret_impl(claim_key, link_secret))
}

/// Decrypt a 32-byte link secret from iv(12) || ciphertext using AES-256-GCM.
#[wasm_bindgen]
pub fn decrypt_claim_secret(claim_key: &[u8], claim_ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::decrypt_claim_secret_impl(claim_key, claim_ciphertext).map(drain))
}

// ---------------------------------------------------------------------------
// Event log / Merkle
// ---------------------------------------------------------------------------

/// Canonicalize a JSON value to deterministic bytes per the BlindKeep
/// canonical-JSON rules (see `doc/SPEC.md`). `json_str` is parsed first so
/// callers don't have to round-trip through serde-wasm-bindgen — pass the
/// output of `JSON.stringify(payload)`. The post-ES2019 `JSON.stringify`
/// default already matches the spec (no extra escape pass on
/// U+2028/U+2029); older runtimes must polyfill.
#[wasm_bindgen]
pub fn canonical_json_bytes(json_str: &str) -> Result<Vec<u8>, JsError> {
    let value: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| JsError::new(&format!("invalid JSON: {e}")))?;
    vault_core::merkle::canonical_json_bytes(&value).map_err(|e| JsError::new(&e.to_string()))
}

/// Compute the Merkle leaf hash for an event-log entry.
/// `entry_id` is a UUID string; `payload_hash` is 32 bytes (the SHA-256 of
/// `canonical_json_bytes(event)`); `blob_hash` should be empty for event-log
/// entries (they have no separate blob). 32 zero bytes are substituted for
/// an empty `blob_hash`, matching the server's leaf construction.
///
/// Argument order matches `vault_core::merkle::leaf_hash` and the Python
/// binding so the same call shape works across all three language surfaces.
#[wasm_bindgen]
pub fn leaf_hash(
    entry_id: &str,
    payload_hash: &[u8],
    blob_hash: &[u8],
    timestamp_millis: i64,
) -> Result<Vec<u8>, JsError> {
    let id = uuid::Uuid::parse_str(entry_id)
        .map_err(|e| JsError::new(&format!("entry_id is not a UUID: {e}")))?;
    let ph: &[u8; 32] = payload_hash
        .try_into()
        .map_err(|_| JsError::new("payload_hash must be 32 bytes"))?;
    let bh: Option<&[u8; 32]> = if blob_hash.is_empty() {
        None
    } else {
        Some(
            blob_hash
                .try_into()
                .map_err(|_| JsError::new("blob_hash must be 32 bytes (or empty)"))?,
        )
    };
    Ok(vault_core::merkle::leaf_hash(id, ph, bh, timestamp_millis).to_vec())
}

/// Verify a Merkle inclusion proof against a tree root. Pure function — no
/// network I/O. `proof` is a JS array of 32-byte sibling hashes (leaf-level
/// upward); `leaf` and `expected_root` are 32 bytes. Returns true iff the
/// reconstruction matches.
#[wasm_bindgen]
pub fn verify_inclusion(
    leaf: &[u8],
    tree_index: i64,
    tree_size: i64,
    proof: JsValue,
    expected_root: &[u8],
) -> Result<bool, JsError> {
    if leaf.len() != 32 {
        return Err(JsError::new("leaf must be 32 bytes"));
    }
    if expected_root.len() != 32 {
        return Err(JsError::new("expected_root must be 32 bytes"));
    }
    let proof_vec: Vec<Vec<u8>> = serde_wasm_bindgen::from_value(proof)
        .map_err(|e| JsError::new(&format!("proof must be an array of byte arrays: {e}")))?;
    let leaf_arr: [u8; 32] = leaf.try_into().unwrap();
    let root_arr: [u8; 32] = expected_root.try_into().unwrap();
    Ok(vault_core::merkle::verify_inclusion(
        &leaf_arr, tree_index, tree_size, &proof_vec, &root_arr,
    ))
}

// ---------------------------------------------------------------------------
// Notarization
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn verify_notarization(
    pubkey: &[u8],
    content_hash: &[u8],
    blob_hash: &[u8],
    timestamp_millis: i64,
    tree_root: &[u8],
    signature: &[u8],
) -> Result<bool, JsError> {
    let bh = if blob_hash.is_empty() {
        None
    } else {
        Some(blob_hash)
    };
    to_js(bindings::verify_notarization_impl(
        pubkey,
        content_hash,
        bh,
        timestamp_millis,
        tree_root,
        signature,
    ))
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn check_policy(policy_json: &str, view_count: i32, operation: &str) -> Result<bool, JsError> {
    to_js(bindings::check_policy_impl(
        policy_json,
        view_count,
        operation,
    ))
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn sha256(data: &[u8]) -> Vec<u8> {
    bindings::sha256_impl(data)
}

// ---------------------------------------------------------------------------
// Padding
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn pad_plaintext(data: &[u8]) -> Vec<u8> {
    bindings::pad_plaintext_impl(data)
}

/// Unpad — throws unless the input is exactly what `pad_plaintext` writes.
/// The only unpad export: readers went strict in #267 phase 5, and the
/// lenient `unpad_plaintext` is gone so the leniency can't come back.
#[wasm_bindgen]
pub fn unpad_plaintext_strict(data: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::unpad_plaintext_strict_impl(data))
}

// ---------------------------------------------------------------------------
// Drops
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn normalize_mnemonic(m: &str) -> String {
    bindings::normalize_mnemonic_impl(m)
}

#[wasm_bindgen]
pub fn derive_drop_lookup_key(mnemonic: &str) -> String {
    bindings::derive_drop_lookup_key_impl(mnemonic)
}

#[wasm_bindgen]
pub fn derive_drop_wrapping_key(mnemonic: &str, version: i32) -> Vec<u8> {
    drain(bindings::derive_drop_wrapping_key_impl(mnemonic, version))
}

#[wasm_bindgen]
pub fn wrap_drop_key(wrapping_key: &[u8], drop_key: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::wrap_drop_key_impl(wrapping_key, drop_key))
}

#[wasm_bindgen]
pub fn unwrap_drop_key(wrapping_key: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::unwrap_drop_key_impl(wrapping_key, wrapped).map(drain))
}

/// Encrypt a drop payload into the canonical drop blob (#266). Pads
/// internally.
#[wasm_bindgen]
pub fn encrypt_drop_blob(drop_key: &[u8], payload: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::encrypt_drop_blob_impl(drop_key, payload))
}

/// Decrypt and unpad a drop blob written by any client (#266). The error
/// message starts with `padding invalid` when the blob authenticated but
/// its padding didn't parse.
#[wasm_bindgen]
pub fn decrypt_drop_blob(drop_key: &[u8], blob: &[u8]) -> Result<Vec<u8>, JsError> {
    to_js(bindings::decrypt_drop_blob_impl(drop_key, blob).map(drain))
}

#[wasm_bindgen]
pub fn generate_bip39_mnemonic() -> String {
    bindings::generate_bip39_mnemonic_impl()
}

#[wasm_bindgen]
pub fn validate_bip39_mnemonic(mnemonic: &str) -> bool {
    bindings::validate_bip39_mnemonic_impl(mnemonic)
}

#[wasm_bindgen]
pub fn derive_will_wrapping_key(mnemonic: &str, version: i32) -> Vec<u8> {
    drain(bindings::derive_will_wrapping_key_impl(mnemonic, version))
}

#[wasm_bindgen]
pub fn derive_will_lookup_key(mnemonic: &str) -> String {
    bindings::derive_will_lookup_key_impl(mnemonic)
}

#[wasm_bindgen]
pub fn derive_recovery_keys(mnemonic: &str, version: i32) -> Result<JsValue, JsError> {
    let (wk, ak) = bindings::derive_recovery_keys_impl(mnemonic, version);
    to_js_val(json_to_js(&serde_json::json!({
        "wrapping_key": drain(wk),
        "auth_key": drain(ak),
    })))
}

// ---------------------------------------------------------------------------
// Envelope
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn build_envelope(filename: &str, data: &[u8], mime_type: &str) -> Vec<u8> {
    bindings::build_envelope_impl(filename, data, mime_type)
}

#[wasm_bindgen]
pub fn parse_envelope(data: &[u8], fallback_id: &str) -> Result<JsValue, JsError> {
    let (name, file_data) = bindings::parse_envelope_impl(data, fallback_id);
    to_js_val(json_to_js(&serde_json::json!({
        "name": name,
        "data": file_data,
    })))
}

/// Decrypt an encrypted blob (V0/V1 auto-detection), unpad, and return plaintext.
#[wasm_bindgen]
pub fn decrypt_blob(item_key: &[u8], blob_data: &[u8], user_id: &str) -> Result<Vec<u8>, JsError> {
    to_js(bindings::decrypt_blob_impl(item_key, blob_data, user_id).map(drain))
}

// ---------------------------------------------------------------------------
// Unlock
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn parse_api_key(raw_key: &str) -> Result<JsValue, JsError> {
    let (prefix, secret) = to_js(bindings::parse_api_key_impl(raw_key))?;
    to_js_val(json_to_js(&serde_json::json!({
        "prefix": prefix,
        "secret": drain(secret),
    })))
}

// ---------------------------------------------------------------------------
// High-level client orchestration (vault_core::client)
// ---------------------------------------------------------------------------

/// Prepare an encrypted item for upload.
/// Returns {encrypted_blob_b64, wrapped_key, nonce}.
#[wasm_bindgen]
pub fn prepare_item_create(
    master_key: &[u8],
    user_id: &str,
    label: &str,
    value: &str,
) -> Result<JsValue, JsError> {
    let (blob_b64, wrapped_key, nonce) = to_js(client_ops::prepare_item_create_impl(
        master_key, user_id, label, value,
    ))?;
    to_js_val(json_to_js(&serde_json::json!({
        "encrypted_blob_b64": blob_b64,
        "wrapped_key": wrapped_key,
        "nonce": nonce,
    })))
}

/// Decrypt an owned item's blob. Returns the parsed SecretBlob as JSON.
#[wasm_bindgen]
pub fn decrypt_owned_item(
    master_key: &[u8],
    user_id: &str,
    wrapped_key: &[u8],
    nonce: &[u8],
    blob_data: &[u8],
) -> Result<JsValue, JsError> {
    let blob: vault_core::envelope::SecretBlob = to_js(client_ops::decrypt_owned_item_impl(
        master_key,
        user_id,
        wrapped_key,
        nonce,
        blob_data,
    ))?;
    to_js_val(json_to_js(&blob))
}

/// Unwrap an owned item's key. Returns the 32-byte item key.
#[wasm_bindgen]
pub fn unwrap_owned_item_key(
    master_key: &[u8],
    user_id: &str,
    wrapped_key: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, JsError> {
    to_js(
        client_ops::unwrap_owned_item_key_impl(master_key, user_id, wrapped_key, nonce).map(drain),
    )
}

/// Prepare a grant: wrap an item key for a recipient.
/// Returns {grant_wrapped_key, ephemeral_pubkey}.
#[wasm_bindgen]
pub fn prepare_grant(item_key: &[u8], recipient_pubkey: &[u8]) -> Result<JsValue, JsError> {
    let (gwk, ep) = to_js(client_ops::prepare_grant_impl(item_key, recipient_pubkey))?;
    to_js_val(json_to_js(&serde_json::json!({
        "grant_wrapped_key": gwk,
        "ephemeral_pubkey": ep,
    })))
}

/// Decrypt a granted item's blob. Returns the parsed SecretBlob as JSON.
#[wasm_bindgen]
pub fn decrypt_granted_item(
    private_key: &[u8],
    recipient_pubkey: &[u8],
    ephemeral_pubkey: &[u8],
    grant_wrapped_key: &[u8],
    blob_data: &[u8],
    grantor_id: &str,
) -> Result<JsValue, JsError> {
    let blob: vault_core::envelope::SecretBlob = to_js(client_ops::decrypt_granted_item_impl(
        private_key,
        recipient_pubkey,
        ephemeral_pubkey,
        grant_wrapped_key,
        blob_data,
        grantor_id,
    ))?;
    to_js_val(json_to_js(&blob))
}

/// Prepare registration key material.
/// Returns {auth_key_hex, public_key, encrypted_private_key, client_salt,
/// encrypted_master_key, master_key}.
#[wasm_bindgen]
pub fn prepare_registration(password: &str) -> Result<JsValue, JsError> {
    let (
        auth_key_hex,
        public_key,
        encrypted_private_key,
        client_salt,
        encrypted_master_key,
        master_key,
    ) = to_js(client_ops::prepare_registration_impl(password))?;
    to_js_val(json_to_js(&serde_json::json!({
        "auth_key_hex": auth_key_hex,
        "public_key": public_key,
        "encrypted_private_key": encrypted_private_key,
        "client_salt": client_salt,
        "encrypted_master_key": encrypted_master_key,
        "master_key": drain(master_key),
    })))
}

/// Prepare login key material.
/// Returns {master_key, auth_key_hex}.
#[wasm_bindgen]
pub fn prepare_login(password: &str, client_salt: &[u8]) -> Result<JsValue, JsError> {
    let (master_key, auth_key_hex) = to_js(client_ops::prepare_login_impl(password, client_salt))?;
    to_js_val(json_to_js(&serde_json::json!({
        "master_key": drain(master_key),
        "auth_key_hex": auth_key_hex,
    })))
}

/// Encrypt a group name. Returns {encrypted_blob_b64, wrapped_key, nonce}.
#[wasm_bindgen]
pub fn encrypt_group(master_key: &[u8], user_id: &str, name: &str) -> Result<JsValue, JsError> {
    let (blob_b64, wrapped_key, nonce) =
        to_js(client_ops::encrypt_group_impl(master_key, user_id, name))?;
    to_js_val(json_to_js(&serde_json::json!({
        "encrypted_blob_b64": blob_b64,
        "wrapped_key": wrapped_key,
        "nonce": nonce,
    })))
}

/// Decrypt a group name from its encrypted blob.
#[wasm_bindgen]
pub fn decrypt_group_name(
    master_key: &[u8],
    user_id: &str,
    wrapped_key: &[u8],
    nonce: &[u8],
    encrypted_blob_b64: &str,
) -> Result<String, JsError> {
    to_js(client_ops::decrypt_group_name_impl(
        master_key,
        user_id,
        wrapped_key,
        nonce,
        encrypted_blob_b64,
    ))
}

// ---------------------------------------------------------------------------
// File item
// ---------------------------------------------------------------------------

/// Encrypt a file item. Returns {envelope_b64, wrapped_key, nonce, encrypted_file}.
#[wasm_bindgen]
pub fn prepare_file_item(
    master_key: &[u8],
    user_id: &str,
    label: &str,
    filename: &str,
    mime_type: &str,
    file_data: &[u8],
) -> Result<JsValue, JsError> {
    let (envelope_b64, wrapped_key, nonce, encrypted_file) =
        to_js(client_ops::prepare_file_item_impl(
            master_key, user_id, label, filename, mime_type, file_data,
        ))?;
    to_js_val(json_to_js(&serde_json::json!({
        "envelope_b64": envelope_b64,
        "wrapped_key": wrapped_key,
        "nonce": nonce,
        "encrypted_file": encrypted_file,
    })))
}

// ---------------------------------------------------------------------------
// Password change
// ---------------------------------------------------------------------------

/// Prepare key material for a password change.
/// Returns {current_auth_key_hex, auth_key_hex, client_salt, encrypted_master_key,
///          encrypted_private_key, master_key}.
#[wasm_bindgen]
pub fn prepare_password_change(
    current_password: &str,
    new_password: &str,
    current_client_salt: &[u8],
    encrypted_private_key: &[u8],
    master_key: &[u8],
    user_id: &str,
) -> Result<JsValue, JsError> {
    let (cur_auth, new_auth, salt, enc_mk, enc_pk, mk) =
        to_js(client_ops::prepare_password_change_impl(
            current_password,
            new_password,
            current_client_salt,
            encrypted_private_key,
            master_key,
            user_id,
        ))?;
    to_js_val(json_to_js(&serde_json::json!({
        "current_auth_key_hex": cur_auth,
        "auth_key_hex": new_auth,
        "client_salt": salt,
        "encrypted_master_key": enc_mk,
        "encrypted_private_key": enc_pk,
        "master_key": drain(mk),
    })))
}

// ---------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------

/// Create a full-access API key. Returns {secret, key_prefix, auth_key_hex, wrapped_master_key}.
#[wasm_bindgen]
pub fn prepare_api_key_full(master_key: &[u8]) -> Result<JsValue, JsError> {
    let (secret, prefix, auth_hex, wmk) = to_js(client_ops::prepare_api_key_full_impl(master_key))?;
    to_js_val(json_to_js(&serde_json::json!({
        "secret": drain(secret),
        "key_prefix": prefix,
        "auth_key_hex": auth_hex,
        "wrapped_master_key": wmk,
    })))
}

/// Create a scoped API key. Returns {secret, key_prefix, auth_key_hex, encrypted_private_key, public_key}.
#[wasm_bindgen]
pub fn prepare_api_key_scoped() -> Result<JsValue, JsError> {
    let (secret, prefix, auth_hex, epk, pk) = to_js(client_ops::prepare_api_key_scoped_impl())?;
    to_js_val(json_to_js(&serde_json::json!({
        "secret": drain(secret),
        "key_prefix": prefix,
        "auth_key_hex": auth_hex,
        "encrypted_private_key": epk,
        "public_key": pk,
    })))
}

// ---------------------------------------------------------------------------
// Will payload
// ---------------------------------------------------------------------------

/// Prepare a will payload. items_json is a JSON array of [{item_id, item_key}].
/// Returns {wrapped_items_json, encrypted_will_key, ephemeral_pubkey}.
#[wasm_bindgen]
pub fn prepare_will_payload(
    user_id: &str,
    items_json: &str,
    heir_pubkey: &[u8],
) -> Result<JsValue, JsError> {
    let (wrapped, ewk, ep) = to_js(client_ops::prepare_will_payload_impl(
        user_id,
        items_json,
        heir_pubkey,
    ))?;
    to_js_val(json_to_js(&serde_json::json!({
        "wrapped_items_json": wrapped,
        "encrypted_will_key": ewk,
        "ephemeral_pubkey": ep,
    })))
}

// ---------------------------------------------------------------------------
// Key management helpers
// ---------------------------------------------------------------------------

/// Decrypt a user's private key from master key + encrypted private key.
#[wasm_bindgen]
pub fn decrypt_private_key_from_master(
    master_key: &[u8],
    encrypted_private_key: &[u8],
    user_id: &str,
) -> Result<Vec<u8>, JsError> {
    to_js(
        client_ops::decrypt_private_key_from_master_impl(
            master_key,
            encrypted_private_key,
            user_id,
        )
        .map(drain),
    )
}

/// Wrap a raw 32-byte key under the user's enc subkey.
/// Returns {wrapped_key, nonce}.
#[wasm_bindgen]
pub fn wrap_key_for_user(
    master_key: &[u8],
    user_id: &str,
    raw_key: &[u8],
) -> Result<JsValue, JsError> {
    let (wk, nonce) = to_js(client_ops::wrap_key_for_user_impl(
        master_key, user_id, raw_key,
    ))?;
    to_js_val(json_to_js(&serde_json::json!({
        "wrapped_key": wk,
        "nonce": nonce,
    })))
}

/// Unwrap an owned item key and re-wrap for an API key's pubkey.
/// Returns {wrapped_key, ephemeral_pubkey, nonce}.
#[wasm_bindgen]
pub fn grant_item_to_api_key(
    master_key: &[u8],
    user_id: &str,
    item_wrapped_key: &[u8],
    item_nonce: &[u8],
    api_key_pubkey: &[u8],
) -> Result<JsValue, JsError> {
    let (wk, ep, nonce) = to_js(client_ops::grant_item_to_api_key_impl(
        master_key,
        user_id,
        item_wrapped_key,
        item_nonce,
        api_key_pubkey,
    ))?;
    to_js_val(json_to_js(&serde_json::json!({
        "wrapped_key": wk,
        "ephemeral_pubkey": ep,
        "nonce": nonce,
    })))
}

/// Decrypt a file item's metadata envelope (inline base64 blob).
#[wasm_bindgen]
pub fn decrypt_owned_inline_envelope(
    master_key: &[u8],
    user_id: &str,
    wrapped_key: &[u8],
    nonce: &[u8],
    encrypted_blob_b64: &str,
) -> Result<JsValue, JsError> {
    let blob = to_js(client_ops::decrypt_owned_inline_envelope_impl(
        master_key,
        user_id,
        wrapped_key,
        nonce,
        encrypted_blob_b64,
    ))?;
    to_js_val(json_to_js(&blob))
}

// ---------------------------------------------------------------------------
// Link-secret grants
// ---------------------------------------------------------------------------

/// Prepare a link-secret grant for an item.
/// Returns {wrapped_key, nonce, link_secret, claim_key, claim_ciphertext,
///          claim_token_hash, file_wrapped_key}.
#[wasm_bindgen]
pub fn prepare_link_grant(item_key: &[u8], file_key: &[u8]) -> Result<JsValue, JsError> {
    let fk = if file_key.is_empty() {
        None
    } else {
        Some(file_key)
    };
    let (wk, nonce, ls, ck, cc, cth, fwk) =
        to_js(client_ops::prepare_link_grant_impl(item_key, fk))?;
    to_js_val(json_to_js(&serde_json::json!({
        "wrapped_key": wk,
        "nonce": nonce,
        "link_secret": drain(ls),
        "claim_key": drain(ck),
        "claim_ciphertext": cc,
        "claim_token_hash": cth,
        "file_wrapped_key": fwk,
    })))
}

/// Decrypt an item from a link-secret grant.
/// Returns the decrypted SecretBlob.
#[wasm_bindgen]
pub fn decrypt_link_grant(
    claim_key: &[u8],
    claim_ciphertext: &[u8],
    wrapped_key: &[u8],
    nonce: &[u8],
    blob_data: &[u8],
    grantor_id: &str,
) -> Result<JsValue, JsError> {
    let blob = to_js(client_ops::decrypt_link_grant_impl(
        claim_key,
        claim_ciphertext,
        wrapped_key,
        nonce,
        blob_data,
        grantor_id,
    ))?;
    to_js_val(json_to_js(&blob))
}

/// Unwrap a link-secret grant's item key without decrypting the blob.
#[wasm_bindgen]
pub fn unwrap_link_grant_key(
    claim_key: &[u8],
    claim_ciphertext: &[u8],
    wrapped_key: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, JsError> {
    to_js(
        client_ops::unwrap_link_grant_key_impl(claim_key, claim_ciphertext, wrapped_key, nonce)
            .map(drain),
    )
}

// ---------------------------------------------------------------------------
// Will payload (mnemonic fallback)
// ---------------------------------------------------------------------------

/// Prepare a will payload using a BIP39 mnemonic for an heir without an account.
/// items_json: `[{"item_id":"...","item_key":[...]}]`
/// Returns {wrapped_items_json, encrypted_will_key, lookup_key, mnemonic}.
#[wasm_bindgen]
pub fn prepare_will_payload_mnemonic(user_id: &str, items_json: &str) -> Result<JsValue, JsError> {
    use vault_core::bindings::client_ops as co;
    let (wij, ewk, lk, mn) = to_js(co::prepare_will_payload_mnemonic_impl(user_id, items_json))?;
    to_js_val(json_to_js(&serde_json::json!({
        "wrapped_items_json": wij,
        "encrypted_will_key": ewk,
        "lookup_key": lk,
        "mnemonic": mn,
    })))
}

// ---------------------------------------------------------------------------
// Input parsing
// ---------------------------------------------------------------------------

/// Parse drop input (URL, mnemonic, UUID+key). Returns a JSON string describing
/// the parsed result.
#[wasm_bindgen]
pub fn parse_drop_input(key: &str, key2: &str) -> Result<String, JsError> {
    use vault_core::bindings::parsing_ops;
    let k2 = if key2.is_empty() { None } else { Some(key2) };
    to_js(parsing_ops::parse_drop_input_impl(key, k2))
}

/// Parse a grant-accept URL. Returns {grant_id, claim_key_b64}.
#[wasm_bindgen]
pub fn parse_grant_url(url: &str) -> Result<JsValue, JsError> {
    use vault_core::bindings::parsing_ops;
    let (gid, ckb) = to_js(parsing_ops::parse_grant_url_impl(url))?;
    to_js_val(json_to_js(&serde_json::json!({
        "grant_id": gid,
        "claim_key_b64": ckb,
    })))
}
