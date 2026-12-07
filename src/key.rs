use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rsa::RsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;

const RSA_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const PBES2_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];

pub struct KeyError {
    pub msg: String,
    pub fix: String,
}

pub struct ParsedKey {
    pub key: RsaPrivateKey,
    pub repaired: bool,
}

fn fail(msg: &str, fix: &str) -> KeyError {
    KeyError {
        msg: msg.to_string(),
        fix: fix.to_string(),
    }
}

const TO_PKCS8: &str = "convert it with: openssl pkcs8 -topk8 -nocrypt -in old.pem -out new.pem";

fn contains_in_prefix(der: &[u8], oid: &[u8; 9]) -> bool {
    der.iter()
        .take(40 + oid.len())
        .collect::<Vec<_>>()
        .windows(oid.len())
        .any(|w| w.iter().zip(oid).all(|(a, b)| **a == *b))
}

pub fn parse_der(der: &[u8]) -> Result<RsaPrivateKey, KeyError> {
    if der.is_empty() {
        return Err(fail(
            "key is empty after decoding",
            "re-export the key and set the variable again",
        ));
    }
    if !contains_in_prefix(der, &RSA_OID) {
        if contains_in_prefix(der, &PBES2_OID) {
            return Err(fail(
                "private key is encrypted",
                "export an unencrypted PKCS8 key (no passphrase)",
            ));
        }
        if der[0] == 0x30 {
            return Err(fail(
                "key is DER but not PKCS8 RSA (looks like PKCS1 or another key type)",
                TO_PKCS8,
            ));
        }
        return Err(fail(
            "decoded bytes are not DER",
            "set the base64 of the binary DER file, not of text",
        ));
    }
    RsaPrivateKey::from_pkcs8_der(der).map_err(|_| {
        fail(
            "private key could not be parsed (damaged or truncated?)",
            "re-export the key and set the variable again",
        )
    })
}

pub fn parse_b64_der(value: &str) -> Result<ParsedKey, KeyError> {
    let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    let der = STANDARD.decode(&compact).map_err(|_| {
        fail(
            "value is not valid base64",
            "set the base64 of the DER key, for example: openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER | base64 -w0",
        )
    })?;
    if der.starts_with(b"-----BEGIN") {
        return Err(fail(
            "value is base64 of PEM text, not of the binary DER key",
            "put the PEM in SNOWFLAKE_PRIVATE_KEY_PEM, or base64 the DER form: openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER | base64 -w0",
        ));
    }
    Ok(ParsedKey {
        key: parse_der(&der)?,
        repaired: false,
    })
}

pub fn parse_pem(value: &str) -> Result<ParsedKey, KeyError> {
    let text = value.replace("\\n", "\n");
    let repaired = text != value || !value.contains('\n');
    let Some(start) = text.find("-----BEGIN ") else {
        return Err(fail(
            "no -----BEGIN ... PRIVATE KEY----- line found",
            "paste the full PEM including its BEGIN and END lines, or use SNOWFLAKE_PRIVATE_KEY_B64_DER",
        ));
    };
    let after = &text[start + 11..];
    let label_len = after
        .find("-----")
        .ok_or_else(|| fail("PEM header is incomplete", "paste the full PEM"))?;
    let label = &after[..label_len];
    let end_marker = format!("-----END {label}-----");
    let body_start = start + 11 + label_len + 5;
    let body_end = text[body_start..].find(&end_marker).ok_or_else(|| {
        fail(
            "PEM has no matching END line (truncated?)",
            "paste the full PEM including its END line",
        )
    })?;
    match label {
        "PRIVATE KEY" => {}
        "ENCRYPTED PRIVATE KEY" => {
            return Err(fail(
                "private key is encrypted",
                "export an unencrypted PKCS8 key (no passphrase)",
            ));
        }
        "RSA PRIVATE KEY" => {
            return Err(fail(
                "PEM is PKCS1 (RSA PRIVATE KEY), PKCS8 is required",
                TO_PKCS8,
            ));
        }
        "EC PRIVATE KEY" => {
            return Err(fail(
                "PEM is an EC key, Snowflake key-pair auth needs RSA",
                "generate an RSA key",
            ));
        }
        "PUBLIC KEY" | "RSA PUBLIC KEY" => {
            return Err(fail(
                "this is a PUBLIC key, the private key is needed",
                "set the private half; register the public half on the Snowflake user",
            ));
        }
        _ => {
            return Err(fail(
                "PEM block is not a PRIVATE KEY",
                "use an unencrypted PKCS8 PRIVATE KEY",
            ));
        }
    }
    let compact: String = text[body_start..body_start + body_end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let der = STANDARD.decode(compact).map_err(|_| {
        fail(
            "PEM body is not valid base64 (damaged or truncated?)",
            "re-export the key and set the variable again",
        )
    })?;
    Ok(ParsedKey {
        key: parse_der(&der)?,
        repaired,
    })
}

pub fn bits(key: &RsaPrivateKey) -> usize {
    key.size() * 8
}
