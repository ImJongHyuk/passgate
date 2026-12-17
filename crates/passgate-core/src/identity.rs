use crate::{PassgateError, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as PqSigner, Verifier as PqVerifier};
use p256::ecdsa::signature::{Signer as EcdsaSigner, Verifier as EcdsaVerifier};
use p256::ecdsa::{Signature as P256Sig, SigningKey as P256Sk, VerifyingKey as P256Vk};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

const DOMAIN_SIG: &[u8] = b"passgate:lease-req:v1:";
const ML_DSA_CTX: &[u8] = b"passgate-v1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyBackend {
    SoftwareHybrid = 0,
    AppleSeHybrid = 1,
    LinuxTpm2Hybrid = 2,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridPublicKey {
    pub v: u8,
    pub backend: KeyBackend,
    pub device_id: String,
    pub p256_sec1_b64: String,
    pub mldsa65_pk_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridSignature {
    pub p256_sig_b64: String,
    pub mldsa65_sig_b64: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridKeypair {
    #[zeroize(skip)]
    pub v: u8,
    #[zeroize(skip)]
    pub backend: KeyBackend,
    #[zeroize(skip)]
    pub device_id: String,
    p256_sk_b64: String,
    mldsa65_sk_b64: String,
    #[zeroize(skip)]
    pub p256_sec1_b64: String,
    #[zeroize(skip)]
    pub mldsa65_pk_b64: String,
}

impl HybridKeypair {
    /// Generate a fresh P-256 ECDSA + ML-DSA-65 (FIPS 204) hybrid device keypair.
    pub fn generate(device_id: impl Into<String>) -> Result<Self> {
        let p256_sk = P256Sk::random(&mut OsRng);
        let p256_vk = VerifyingKeyBytes::from_vk(p256_sk.verifying_key());
        let (pq_pk, pq_sk) =
            ml_dsa_65::try_keygen().map_err(|e| PassgateError::Crypto(format!("ml-dsa-65 keygen: {e}")))?;

        Ok(Self {
            v: 1,
            backend: KeyBackend::SoftwareHybrid,
            device_id: device_id.into(),
            p256_sk_b64: URL_SAFE_NO_PAD.encode(p256_sk.to_bytes()),
            mldsa65_sk_b64: URL_SAFE_NO_PAD.encode(pq_sk.into_bytes()),
            p256_sec1_b64: URL_SAFE_NO_PAD.encode(p256_vk.0),
            mldsa65_pk_b64: URL_SAFE_NO_PAD.encode(pq_pk.into_bytes()),
        })
    }

    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            v: self.v,
            backend: self.backend,
            device_id: self.device_id.clone(),
            p256_sec1_b64: self.p256_sec1_b64.clone(),
            mldsa65_pk_b64: self.mldsa65_pk_b64.clone(),
        }
    }

    pub fn sign(&self, payload: &[u8]) -> Result<HybridSignature> {
        let msg = framed_message(payload);

        // 1. P-256 ECDSA signature
        let p256_raw = URL_SAFE_NO_PAD
            .decode(&self.p256_sk_b64)
            .map_err(|e| PassgateError::Crypto(e.to_string()))?;
        let p256_sk =
            P256Sk::from_slice(&p256_raw).map_err(|e| PassgateError::Crypto(e.to_string()))?;
        let p256_sig: P256Sig = p256_sk.sign(&msg);

        // 2. ML-DSA-65 (FIPS 204) signature
        let pq_raw = URL_SAFE_NO_PAD
            .decode(&self.mldsa65_sk_b64)
            .map_err(|e| PassgateError::Crypto(e.to_string()))?;
        let pq_arr: [u8; ml_dsa_65::SK_LEN] = pq_raw
            .try_into()
            .map_err(|_| PassgateError::Crypto("invalid ml-dsa-65 sk length".into()))?;
        let pq_sk = ml_dsa_65::PrivateKey::try_from_bytes(pq_arr)
            .map_err(|e| PassgateError::Crypto(format!("ml-dsa-65 sk parse: {e}")))?;
        let pq_sig = pq_sk
            .try_sign(&msg, ML_DSA_CTX)
            .map_err(|e| PassgateError::Crypto(format!("ml-dsa-65 sign: {e}")))?;

        Ok(HybridSignature {
            p256_sig_b64: URL_SAFE_NO_PAD.encode(p256_sig.to_bytes()),
            mldsa65_sig_b64: URL_SAFE_NO_PAD.encode(pq_sig),
        })
    }
}

impl HybridPublicKey {
    /// Fail-closed verification: BOTH P-256 ECDSA AND ML-DSA-65 signatures must pass.
    pub fn verify(&self, payload: &[u8], sig: &HybridSignature) -> Result<()> {
        let msg = framed_message(payload);

        // 1. Verify P-256 ECDSA
        let vk_raw = URL_SAFE_NO_PAD
            .decode(&self.p256_sec1_b64)
            .map_err(|e| PassgateError::InvalidDeviceSignature(format!("p256 pk b64: {e}")))?;
        let vk = P256Vk::from_sec1_bytes(&vk_raw)
            .map_err(|e| PassgateError::InvalidDeviceSignature(format!("p256 pk: {e}")))?;
        let p256_sig_raw = URL_SAFE_NO_PAD
            .decode(&sig.p256_sig_b64)
            .map_err(|e| PassgateError::InvalidDeviceSignature(format!("p256 sig b64: {e}")))?;
        let p256_sig = P256Sig::from_slice(&p256_sig_raw)
            .map_err(|e| PassgateError::InvalidDeviceSignature(format!("p256 sig: {e}")))?;
        vk.verify(&msg, &p256_sig)
            .map_err(|_| PassgateError::InvalidDeviceSignature("p256 verification failed".into()))?;

        // 2. Verify ML-DSA-65 (FIPS 204)
        let pq_pk_raw = URL_SAFE_NO_PAD
            .decode(&self.mldsa65_pk_b64)
            .map_err(|e| PassgateError::InvalidDeviceSignature(format!("mldsa65 pk b64: {e}")))?;
        let pq_pk_arr: [u8; ml_dsa_65::PK_LEN] = pq_pk_raw
            .try_into()
            .map_err(|_| PassgateError::InvalidDeviceSignature("mldsa65 pk length".into()))?;
        let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(pq_pk_arr)
            .map_err(|e| PassgateError::InvalidDeviceSignature(format!("mldsa65 pk parse: {e}")))?;

        let pq_sig_raw = URL_SAFE_NO_PAD
            .decode(&sig.mldsa65_sig_b64)
            .map_err(|e| PassgateError::InvalidDeviceSignature(format!("mldsa65 sig b64: {e}")))?;
        let pq_sig_arr: [u8; ml_dsa_65::SIG_LEN] = pq_sig_raw
            .try_into()
            .map_err(|_| PassgateError::InvalidDeviceSignature("mldsa65 sig length".into()))?;
        if !pq_pk.verify(&msg, &pq_sig_arr, ML_DSA_CTX) {
            return Err(PassgateError::InvalidDeviceSignature(
                "ml-dsa-65 verification failed".into(),
            ));
        }

        Ok(())
    }
}

struct VerifyingKeyBytes(Vec<u8>);
impl VerifyingKeyBytes {
    fn from_vk(vk: &P256Vk) -> Self {
        Self(vk.to_encoded_point(true).as_bytes().to_vec())
    }
}

fn framed_message(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN_SIG.len() + payload.len());
    out.extend_from_slice(DOMAIN_SIG);
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_p256_mldsa65_sign_and_mutation_fail_closed() {
        let kp = HybridKeypair::generate("w3-dev").unwrap();
        let pk = kp.public_key();
        let payload = b"{\"device_id\":\"w3-dev\",\"ttl\":86400}";
        let sig = kp.sign(payload).unwrap();

        assert!(pk.verify(payload, &sig).is_ok());

        // Mutating payload fails
        assert!(pk.verify(b"tampered", &sig).is_err());

        // Corrupting ONLY P-256 half must fail
        let mut bad_p256 = sig.clone();
        let mut raw = URL_SAFE_NO_PAD.decode(&bad_p256.p256_sig_b64).unwrap();
        raw[0] ^= 0xff;
        bad_p256.p256_sig_b64 = URL_SAFE_NO_PAD.encode(raw);
        assert!(pk.verify(payload, &bad_p256).is_err());

        // Corrupting ONLY ML-DSA-65 half must fail
        let mut bad_pq = sig.clone();
        let mut pq_raw = URL_SAFE_NO_PAD.decode(&bad_pq.mldsa65_sig_b64).unwrap();
        pq_raw[10] ^= 0xff;
        bad_pq.mldsa65_sig_b64 = URL_SAFE_NO_PAD.encode(pq_raw);
        assert!(pk.verify(payload, &bad_pq).is_err());
    }
}
