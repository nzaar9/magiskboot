//! AVB 1.0 boot image signing and verification.
//!
//! Ported from sign.rs in the Magisk source. Implements the BootSignature
//! ASN.1 DER structure used by Android Verified Boot 1.0:
//!
//!   BootSignature ::= SEQUENCE {
//!       formatVersion INTEGER,
//!       certificate Certificate,
//!       algorithmIdentifier AlgorithmIdentifier,
//!       authenticatedAttributes SEQUENCE { target STRING, length INTEGER },
//!       signature OCTET STRING
//!   }
//!
//! Supports RSA and ECDSA (P-256, P-384) signing/verification.
//! Embeds the default Android verity test keys (verity.x509.pem / verity.pk8)
//! from the Magisk repository so signing works out of the box.
//!
//! Also provides SHA1/SHA256 hashing utilities used by the boot image
//! checksum computation.

use std::io;

use der::asn1::{OctetString, PrintableString};
use der::referenced::OwnedToRef;
use der::{Decode, DecodePem, Encode, Sequence, SliceReader};
use digest::Digest;
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::pkcs8::DecodePrivateKey as _;
use p384::ecdsa::{
    Signature as P384Signature, SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey,
};
use rsa::pkcs1v15::{
    Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
use rsa::pkcs8::SubjectPublicKeyInfoRef;
use rsa::signature::SignatureEncoding;
use rsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::{Sha256, Sha384};
use x509_cert::Certificate;
use x509_cert::der::Any;
use x509_cert::spki::AlgorithmIdentifier;

// Embedded default verity keys
const VERITY_PEM: &[u8] = include_bytes!("../keys/verity.x509.pem");
const VERITY_PK8: &[u8] = include_bytes!("../keys/verity.pk8");

// ─── SHA abstraction ─────────────────────────────────────────────────────────

pub enum Sha {
    Sha1(Sha1),
    Sha256(Sha256),
}

impl Sha {
    pub fn new(use_sha1: bool) -> Self {
        if use_sha1 {
            Sha::Sha1(Sha1::new())
        } else {
            Sha::Sha256(Sha256::new())
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Sha::Sha1(h) => Digest::update(h, data),
            Sha::Sha256(h) => Digest::update(h, data),
        }
    }

    pub fn finalize(self) -> Vec<u8> {
        match self {
            Sha::Sha1(h) => h.finalize().to_vec(),
            Sha::Sha256(h) => h.finalize().to_vec(),
        }
    }

    pub fn output_size(&self) -> usize {
        match self {
            Sha::Sha1(_) => 20,
            Sha::Sha256(_) => 32,
        }
    }
}

pub fn sha1_hash(data: &[u8]) -> Vec<u8> {
    let mut h = Sha1::new();
    Digest::update(&mut h, data);
    h.finalize().to_vec()
}

pub fn sha256_hash(data: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    Digest::update(&mut h, data);
    h.finalize().to_vec()
}

// ─── Signing key abstraction ─────────────────────────────────────────────────

enum SignKey {
    Rsa(RsaSigningKey<Sha256>),
    P256(P256SigningKey),
    P384(P384SigningKey),
}

enum VerifyKey {
    Rsa(RsaVerifyingKey<Sha256>),
    P256(P256VerifyingKey),
    P384(P384VerifyingKey),
}

trait DynDigestTrait {
    fn update(&mut self, data: &[u8]);
    fn finalize_reset(&mut self) -> Vec<u8>;
}

struct DigestWrapper<D: Digest + Clone>(D);

impl<D: Digest + Clone> DynDigestTrait for DigestWrapper<D> {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }

    fn finalize_reset(&mut self) -> Vec<u8> {
        let cloned = self.0.clone();
        let result = Digest::finalize(cloned);
        self.0 = D::new();
        result.to_vec()
    }
}

struct Signer {
    digest: Box<dyn DynDigestTrait>,
    key: SignKey,
}

struct Verifier {
    digest: Box<dyn DynDigestTrait>,
    key: VerifyKey,
}

impl Signer {
    fn from_private_key(key_der: &[u8]) -> io::Result<Self> {
        if let Ok(rsa) = RsaPrivateKey::from_pkcs8_der(key_der) {
            return Ok(Signer {
                digest: Box::new(DigestWrapper(Sha256::new())),
                key: SignKey::Rsa(RsaSigningKey::<Sha256>::new(rsa)),
            });
        }
        if let Ok(ec) = P256SigningKey::from_pkcs8_der(key_der) {
            return Ok(Signer {
                digest: Box::new(DigestWrapper(Sha256::new())),
                key: SignKey::P256(ec),
            });
        }
        if let Ok(ec) = <P384SigningKey as p384::pkcs8::DecodePrivateKey>::from_pkcs8_der(key_der) {
            return Ok(Signer {
                digest: Box::new(DigestWrapper(Sha384::new())),
                key: SignKey::P384(ec),
            });
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported private key format (RSA, P-256, P-384 supported)",
        ))
    }

    fn update(&mut self, data: &[u8]) {
        self.digest.update(data);
    }

    fn sign(mut self) -> io::Result<Vec<u8>> {
        let hash = self.digest.finalize_reset();
        let sig = match &self.key {
            SignKey::Rsa(key) => {
                let sig: RsaSignature = key
                    .sign_prehash(&hash)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                sig.to_vec()
            }
            SignKey::P256(key) => {
                let sig: P256Signature = key
                    .sign_prehash(&hash)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                sig.to_vec()
            }
            SignKey::P384(key) => {
                let sig: P384Signature = key
                    .sign_prehash(&hash)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                sig.to_vec()
            }
        };
        Ok(sig)
    }
}

impl Verifier {
    fn from_public_key(spki: SubjectPublicKeyInfoRef<'_>) -> io::Result<Self> {
        if let Ok(rsa) = RsaPublicKey::try_from(spki.clone()) {
            return Ok(Verifier {
                digest: Box::new(DigestWrapper(Sha256::new())),
                key: VerifyKey::Rsa(RsaVerifyingKey::<Sha256>::new(rsa)),
            });
        }
        if let Ok(ec) = P256VerifyingKey::try_from(spki.clone()) {
            return Ok(Verifier {
                digest: Box::new(DigestWrapper(Sha256::new())),
                key: VerifyKey::P256(ec),
            });
        }
        if let Ok(ec) = P384VerifyingKey::try_from(spki) {
            return Ok(Verifier {
                digest: Box::new(DigestWrapper(Sha384::new())),
                key: VerifyKey::P384(ec),
            });
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported public key format (RSA, P-256, P-384 supported)",
        ))
    }

    fn update(&mut self, data: &[u8]) {
        self.digest.update(data);
    }

    fn verify(mut self, signature: &[u8]) -> io::Result<()> {
        let hash = self.digest.finalize_reset();
        match &self.key {
            VerifyKey::Rsa(key) => {
                let sig = RsaSignature::try_from(signature)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                key.verify_prehash(&hash, &sig)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
            }
            VerifyKey::P256(key) => {
                let sig = P256Signature::from_slice(signature)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                key.verify_prehash(&hash, &sig)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
            }
            VerifyKey::P384(key) => {
                let sig = P384Signature::from_slice(signature)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                key.verify_prehash(&hash, &sig)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
            }
        }
    }
}

// ─── AVB 1.0 BootSignature ASN.1 structures ─────────────────────────────────

#[derive(Sequence)]
struct AuthenticatedAttributes {
    target: PrintableString,
    length: u64,
}

#[derive(Sequence)]
struct BootSignature {
    format_version: i32,
    certificate: Certificate,
    algorithm_identifier: AlgorithmIdentifier<Any>,
    authenticated_attributes: AuthenticatedAttributes,
    signature: OctetString,
}

impl BootSignature {
    fn verify(self, payload: &[u8]) -> io::Result<()> {
        if self.authenticated_attributes.length as usize != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid image size in signature",
            ));
        }
        let mut verifier = Verifier::from_public_key(
            self.certificate
                .tbs_certificate
                .subject_public_key_info
                .owned_to_ref(),
        )?;
        verifier.update(payload);
        let attr_der = self
            .authenticated_attributes
            .to_der()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        verifier.update(&attr_der);
        verifier.verify(self.signature.as_bytes())?;
        Ok(())
    }
}

// ─── Public API ──────────────────────────────────────────────────────────────

/// Verify AVB 1.0 boot image signature
pub fn verify_boot_image(image_path: &str) -> io::Result<bool> {
    let data = std::fs::read(image_path)?;
    let boot = crate::bootimg::BootImage::parse(data)?;

    if boot.tail_offset >= boot.data.len() {
        eprintln!("No signature found");
        return Ok(false);
    }

    let tail = &boot.data[boot.tail_offset..];

    if tail.starts_with(b"AVB0") {
        eprintln!("AVB 2.0 found - use avbtool to verify");
        return Ok(false);
    }

    let mut reader = SliceReader::new(tail)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let sig = match BootSignature::decode(&mut reader) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("No valid AVB 1.0 signature found");
            return Ok(false);
        }
    };

    let payload = &boot.data[boot.header_offset..boot.tail_offset];
    match sig.verify(payload) {
        Ok(()) => {
            eprintln!("AVB 1.0 signature is VALID");
            Ok(true)
        }
        Err(e) => {
            eprintln!("AVB 1.0 signature is INVALID: {e}");
            Ok(false)
        }
    }
}

/// Sign a boot image with AVB 1.0 signature
pub fn sign_boot_image(
    image_path: &str,
    name: Option<&str>,
    cert_path: Option<&str>,
    key_path: Option<&str>,
) -> io::Result<()> {
    let target_name = name.unwrap_or("/boot");

    let cert_bytes = match cert_path {
        Some(p) => std::fs::read(p)?,
        None => VERITY_PEM.to_vec(),
    };
    let cert = Certificate::from_pem(&cert_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Failed to parse certificate: {e}")))?;

    let key_bytes = match key_path {
        Some(p) => std::fs::read(p)?,
        None => VERITY_PK8.to_vec(),
    };

    let img_data = std::fs::read(image_path)?;
    let boot = crate::bootimg::BootImage::parse(img_data.clone())?;

    let payload = &img_data[boot.header_offset..boot.tail_offset];
    let payload_len = payload.len() as u64;

    let attr = AuthenticatedAttributes {
        target: PrintableString::new(target_name.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
        length: payload_len,
    };

    let mut signer = Signer::from_private_key(&key_bytes)?;
    signer.update(payload);
    let attr_der = attr
        .to_der()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
    signer.update(&attr_der);
    let sig_bytes = signer.sign()?;

    let alg_id = cert.signature_algorithm.clone();
    let boot_sig = BootSignature {
        format_version: 1,
        certificate: cert,
        algorithm_identifier: alg_id,
        authenticated_attributes: attr,
        signature: OctetString::new(sig_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?,
    };

    let sig_der = boot_sig
        .to_der()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

    let mut out_data = img_data[..boot.tail_offset].to_vec();
    out_data.extend_from_slice(&sig_der);
    std::fs::write(image_path, &out_data)?;

    eprintln!("Signed [{image_path}] with AVB 1.0 ({} bytes signature)", sig_der.len());
    Ok(())
}

/// Compute SHA1 of a file and print it
pub fn sha1_cmd(file_path: &str) -> io::Result<()> {
    let data = std::fs::read(file_path)?;
    let hash = sha1_hash(&data);
    for byte in &hash {
        print!("{byte:02x}");
    }
    println!();
    Ok(())
}
