use crate::{CaAlgorithm, KeyBytes, PkiError};
use ed25519_dalek::Signer;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rcgen::{PublicKeyData, SigningKey};
use zeroize::Zeroizing;

pub(crate) enum Secret {
    Ed(ed25519_dalek::SigningKey),
    Ec(p256::ecdsa::SigningKey),
}

pub(crate) struct Key {
    secret: Secret,
    public: Vec<u8>,
}

impl Key {
    pub(crate) fn generate(alg: CaAlgorithm, fips: bool) -> Result<Self, PkiError> {
        check_algorithm(alg, fips)?;
        let mut seed = Zeroizing::new([0_u8; 32]);
        loop {
            getrandom::fill(seed.as_mut()).map_err(|_| PkiError::Crypto)?;
            let secret = match alg {
                CaAlgorithm::Ed25519 => Secret::Ed(ed25519_dalek::SigningKey::from_bytes(&seed)),
                CaAlgorithm::EcP256 => {
                    let Ok(key) = p256::ecdsa::SigningKey::from_slice(seed.as_ref()) else {
                        continue;
                    };
                    Secret::Ec(key)
                }
            };
            return Ok(Self::new(secret));
        }
    }

    fn new(secret: Secret) -> Self {
        let public = match &secret {
            Secret::Ed(k) => k.verifying_key().to_bytes().to_vec(),
            Secret::Ec(k) => k.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
        };
        Self { secret, public }
    }

    pub(crate) fn load(bytes: &[u8], fips: bool) -> Result<Self, PkiError> {
        if bytes.len() > 4096 {
            return Err(PkiError::Oversized);
        }
        if fips {
            vaelguard_seal::validate_pkcs8_fips(bytes)
                .map_err(|_| PkiError::UnsupportedAlgorithm)?;
        }
        if let Ok(k) = ed25519_dalek::SigningKey::from_pkcs8_der(bytes) {
            check_algorithm(CaAlgorithm::Ed25519, fips)?;
            return Ok(Self::new(Secret::Ed(k)));
        }
        p256::SecretKey::from_pkcs8_der(bytes)
            .map(|k| Self::new(Secret::Ec(k.into())))
            .map_err(|_| PkiError::InvalidKey)
    }

    pub(crate) fn alg(&self) -> CaAlgorithm {
        match self.secret {
            Secret::Ed(_) => CaAlgorithm::Ed25519,
            Secret::Ec(_) => CaAlgorithm::EcP256,
        }
    }

    pub(crate) fn export(&self) -> Result<KeyBytes, PkiError> {
        let der = match &self.secret {
            Secret::Ed(k) => k.to_pkcs8_der(),
            Secret::Ec(k) => k.to_pkcs8_der(),
        }
        .map_err(|_| PkiError::InvalidKey)?;
        Ok(KeyBytes(Zeroizing::new(der.as_bytes().to_vec())))
    }

    pub(crate) fn ssh_signature(&self, message: &[u8]) -> Result<Vec<u8>, PkiError> {
        match &self.secret {
            Secret::Ed(k) => Ok(k.sign(message).to_bytes().to_vec()),
            Secret::Ec(k) => {
                let sig: p256::ecdsa::Signature =
                    k.try_sign(message).map_err(|_| PkiError::Crypto)?;
                let mut out = Vec::new();
                for scalar in [sig.r().to_bytes(), sig.s().to_bytes()] {
                    let start = scalar.iter().position(|b| *b != 0).unwrap_or(scalar.len());
                    let mut bytes = scalar[start..].to_vec();
                    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
                        bytes.insert(0, 0);
                    }
                    crate::ssh::string(&mut out, &bytes)?;
                }
                Ok(out)
            }
        }
    }
}

impl PublicKeyData for Key {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        match self.alg() {
            CaAlgorithm::Ed25519 => &rcgen::PKCS_ED25519,
            CaAlgorithm::EcP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        }
    }
}

impl SigningKey for Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        match &self.secret {
            Secret::Ed(k) => Ok(k.sign(msg).to_bytes().to_vec()),
            Secret::Ec(k) => {
                let sig: p256::ecdsa::DerSignature =
                    k.try_sign(msg).map_err(|_| rcgen::Error::RingUnspecified)?;
                Ok(sig.as_bytes().to_vec())
            }
        }
    }
}

pub(crate) fn check_algorithm(alg: CaAlgorithm, fips: bool) -> Result<(), PkiError> {
    if fips && alg == CaAlgorithm::Ed25519 {
        Err(PkiError::UnsupportedAlgorithm)
    } else {
        Ok(())
    }
}
