use crate::caveat::{Caveat, EvalContext};
use crate::{PassgateError, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha3 = Hmac<Sha3_256>;

const DOMAIN_ROOT: &[u8] = b"passgate:macaroon:v1:";
const DOMAIN_CAVEAT: &[u8] = b"passgate:caveat:v1:";
const WIRE_PREFIX: &str = "pg1.";

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RootKey([u8; 32]);

impl RootKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let raw = hex::decode(s.trim()).map_err(|e| PassgateError::Crypto(e.to_string()))?;
        if raw.len() != 32 {
            return Err(PassgateError::Crypto(format!(
                "root key must be 32 bytes, got {}",
                raw.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Macaroon {
    pub v: u8,
    pub jti: String,
    pub caveats: Vec<String>,
    pub tag_hex: String,
}

impl Macaroon {
    /// Mint a fresh root Macaroon signed with the server's root key `K`.
    pub fn mint(root_key: &RootKey, caveats: &[Caveat]) -> Result<Self> {
        let mut jti_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut jti_bytes);
        let jti = hex::encode(jti_bytes);
        Self::mint_with_jti(root_key, jti, caveats)
    }

    pub fn mint_with_jti(root_key: &RootKey, jti: String, caveats: &[Caveat]) -> Result<Self> {
        if jti.len() < 16 || !jti.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(PassgateError::InvalidEncoding(
                "jti must be >= 16 hex chars".to_string(),
            ));
        }
        let mut tag = hmac_step(root_key.as_bytes(), DOMAIN_ROOT, jti.as_bytes())?;
        let mut cav_strings = Vec::with_capacity(caveats.len());
        for c in caveats {
            let cs = c.to_string();
            // Validate round-trip parsing
            Caveat::parse(&cs)?;
            tag = hmac_step(&*tag, DOMAIN_CAVEAT, cs.as_bytes())?;
            cav_strings.push(cs);
        }
        Ok(Self {
            v: 1,
            jti,
            caveats: cav_strings,
            tag_hex: hex::encode(&*tag),
        })
    }

    /// Offline attenuation: narrow an existing Macaroon without possessing the server root key.
    pub fn attenuate(&self, extra_caveats: &[Caveat]) -> Result<Self> {
        if self.v != 1 {
            return Err(PassgateError::InvalidEncoding(format!(
                "unsupported version {}",
                self.v
            )));
        }
        let mut tag = decode_tag(&self.tag_hex)?;
        let mut caveats = self.caveats.clone();
        for c in extra_caveats {
            let cs = c.to_string();
            Caveat::parse(&cs)?;
            tag = hmac_step(&*tag, DOMAIN_CAVEAT, cs.as_bytes())?;
            caveats.push(cs);
        }
        Ok(Self {
            v: self.v,
            jti: self.jti.clone(),
            caveats,
            tag_hex: hex::encode(&*tag),
        })
    }

    /// Verify cryptographic HMAC-SHA3-256 chain AND evaluate every caveat monotonically.
    pub fn verify(&self, root_key: &RootKey, ctx: &EvalContext<'_>) -> Result<()> {
        self.verify_signature(root_key)?;
        for raw in &self.caveats {
            let cav = Caveat::parse(raw)?;
            cav.evaluate(ctx)?;
        }
        Ok(())
    }

    /// Verify only the cryptographic HMAC-SHA3-256 chain (constant-time).
    pub fn verify_signature(&self, root_key: &RootKey) -> Result<()> {
        if self.v != 1 {
            return Err(PassgateError::InvalidEncoding(format!(
                "unsupported version {}",
                self.v
            )));
        }
        let presented = decode_tag(&self.tag_hex)?;
        let mut expected = hmac_step(root_key.as_bytes(), DOMAIN_ROOT, self.jti.as_bytes())?;
        for cs in &self.caveats {
            expected = hmac_step(&*expected, DOMAIN_CAVEAT, cs.as_bytes())?;
        }
        if bool::from(expected.ct_eq(&*presented)) {
            Ok(())
        } else {
            Err(PassgateError::InvalidSignature)
        }
    }

    /// Encode to compact bearer-safe token `pg1.<base64url>`.
    pub fn encode(&self) -> Result<String> {
        let json = serde_json::to_vec(self).map_err(|e| PassgateError::Crypto(e.to_string()))?;
        Ok(format!("{WIRE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
    }

    /// Decode from `pg1.<base64url>`.
    pub fn decode(token: &str) -> Result<Self> {
        let b64 = token
            .trim()
            .strip_prefix(WIRE_PREFIX)
            .ok_or_else(|| PassgateError::InvalidEncoding("missing 'pg1.' prefix".to_string()))?;
        let raw = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| PassgateError::InvalidEncoding(e.to_string()))?;
        let mac: Self = serde_json::from_slice(&raw)
            .map_err(|e| PassgateError::InvalidEncoding(e.to_string()))?;
        if mac.v != 1 {
            return Err(PassgateError::InvalidEncoding(format!(
                "unsupported version {}",
                mac.v
            )));
        }
        decode_tag(&mac.tag_hex)?;
        Ok(mac)
    }

    /// Effective expiry (minimum `exp=` across all caveats), if any.
    pub fn effective_exp(&self) -> Option<u64> {
        self.caveats
            .iter()
            .filter_map(|c| match Caveat::parse(c).ok()? {
                Caveat::Exp(ts) => Some(ts),
                _ => None,
            })
            .min()
    }
}

fn hmac_step(key: &[u8], domain: &[u8], data: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut mac =
        HmacSha3::new_from_slice(key).map_err(|e| PassgateError::Crypto(e.to_string()))?;
    mac.update(domain);
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&out);
    Ok(arr)
}

fn decode_tag(tag_hex: &str) -> Result<Zeroizing<[u8; 32]>> {
    let raw = hex::decode(tag_hex)
        .map_err(|e| PassgateError::InvalidEncoding(format!("bad tag hex: {e}")))?;
    if raw.len() != 32 {
        return Err(PassgateError::InvalidEncoding(format!(
            "tag must be 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&raw);
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_attenuate_verify_roundtrip() {
        let key = RootKey::generate();
        let root = Macaroon::mint(
            &key,
            &[Caveat::Exp(2000), Caveat::Target("openrouter".into())],
        )
        .unwrap();
        let wire = root.encode().unwrap();
        assert!(wire.starts_with("pg1."));

        // Offline attenuation without root key
        let decoded = Macaroon::decode(&wire).unwrap();
        let sub = decoded
            .attenuate(&[
                Caveat::Exp(1500),
                Caveat::Model("google/gemini-4-neon".into()),
                Caveat::MaxReq(2),
            ])
            .unwrap();

        let ok_ctx = EvalContext {
            now_unix: 1400,
            target: "openrouter",
            model: Some("google/gemini-4-neon"),
            request_count: 2,
        };
        assert!(sub.verify(&key, &ok_ctx).is_ok());
        assert_eq!(sub.effective_exp(), Some(1500));
    }

    #[test]
    fn mutation_tamper_or_drop_caveat_must_fail() {
        let key = RootKey::generate();
        let root = Macaroon::mint(
            &key,
            &[Caveat::Exp(2000), Caveat::Target("openrouter".into())],
        )
        .unwrap();
        let sub = root
            .attenuate(&[Caveat::Model("google/gemini-4-neon".into())])
            .unwrap();

        // 1. Dropping a caveat fails signature
        let mut dropped = sub.clone();
        dropped.caveats.pop();
        assert!(matches!(
            dropped.verify_signature(&key),
            Err(PassgateError::InvalidSignature)
        ));

        // 2. Loosening exp fails signature
        let mut loosened = sub.clone();
        loosened.caveats[0] = "exp=9999".into();
        assert!(matches!(
            loosened.verify_signature(&key),
            Err(PassgateError::InvalidSignature)
        ));

        // 3. Flipping 1 hex nibble of tag fails signature
        let mut bad_tag = sub.clone();
        let first = bad_tag.tag_hex.as_bytes()[0];
        let flipped = if first == b'0' { '1' } else { '0' };
        bad_tag.tag_hex.replace_range(0..1, &flipped.to_string());
        assert!(matches!(
            bad_tag.verify_signature(&key),
            Err(PassgateError::InvalidSignature)
        ));

        // 4. Wrong model / expired / wrong target / over max_req all denied
        let base_ctx = EvalContext {
            now_unix: 1000,
            target: "openrouter",
            model: Some("openai/gpt-expensive"),
            request_count: 1,
        };
        assert!(matches!(
            sub.verify(&key, &base_ctx),
            Err(PassgateError::CaveatDenied(_))
        ));

        let exp_ctx = EvalContext {
            now_unix: 2001,
            target: "openrouter",
            model: Some("google/gemini-4-neon"),
            request_count: 1,
        };
        assert!(matches!(
            sub.verify(&key, &exp_ctx),
            Err(PassgateError::CaveatDenied(_))
        ));

        let tgt_ctx = EvalContext {
            now_unix: 1000,
            target: "github",
            model: Some("google/gemini-4-neon"),
            request_count: 1,
        };
        assert!(matches!(
            sub.verify(&key, &tgt_ctx),
            Err(PassgateError::CaveatDenied(_))
        ));

        let sub_lim = sub.attenuate(&[Caveat::MaxReq(2)]).unwrap();
        let over_ctx = EvalContext {
            now_unix: 1000,
            target: "openrouter",
            model: Some("google/gemini-4-neon"),
            request_count: 3,
        };
        assert!(matches!(
            sub_lim.verify(&key, &over_ctx),
            Err(PassgateError::CaveatDenied(_))
        ));
    }
}
