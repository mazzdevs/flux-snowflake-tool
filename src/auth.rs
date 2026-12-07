use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::sha2::{Digest, Sha256};
use rsa::signature::{SignatureEncoding, Signer};
use serde_json::json;

const SUFFIX: &str = ".snowflakecomputing.com";

/// Returns (API host, uppercase JWT account identifier) per the SQL API rules.
pub fn account_parts(account: &str) -> Result<(String, String), &'static str> {
    let lowered = account.trim().to_lowercase();
    let acct = lowered.strip_suffix(SUFFIX).unwrap_or(&lowered);
    let label = acct.replace('_', "-");
    let valid = !label.is_empty()
        && label.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !part.starts_with('-')
                && !part.ends_with('-')
        });
    if !valid {
        return Err("not a valid account identifier");
    }
    let jwt = if label.contains(".global") {
        label.replace('.', "-")
    } else {
        label.split('.').next().unwrap_or_default().to_string()
    };
    Ok((format!("{label}{SUFFIX}"), jwt.to_uppercase()))
}

pub fn public_fingerprint(key: &RsaPrivateKey) -> Vec<u8> {
    let der = key
        .to_public_key()
        .to_public_key_der()
        .expect("RSA public key always encodes");
    Sha256::digest(der.as_bytes()).to_vec()
}

pub fn make_jwt(
    key: &RsaPrivateKey,
    account: &str,
    user: &str,
    now: u64,
    lifetime: u64,
) -> Result<String, &'static str> {
    let (_, acct) = account_parts(account)?;
    let qualified = format!("{acct}.{}", user.trim().to_uppercase());
    let fingerprint = format!("SHA256:{}", STANDARD.encode(public_fingerprint(key)));
    let header = URL_SAFE_NO_PAD.encode(json!({"alg": "RS256", "typ": "JWT"}).to_string());
    let payload = URL_SAFE_NO_PAD.encode(
        json!({"iss": format!("{qualified}.{fingerprint}"), "sub": qualified, "iat": now, "exp": now + lifetime}).to_string(),
    );
    let signing_input = format!("{header}.{payload}");
    let signature = SigningKey::<Sha256>::new(key.clone()).sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_vec())
    ))
}
