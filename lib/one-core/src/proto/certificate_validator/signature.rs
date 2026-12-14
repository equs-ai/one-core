//! X.509 certificate and CRL signature verification. `x509-parser` verifies ECDSA only for P-256
//! and P-384 with SHA-256 or SHA-384; the remaining NIST combinations, P-521 and SHA-512 among
//! them, are verified here.
//!
//! Temporary: `x509-parser` gained P-521 verification on its `master` branch (rusticata/x509-parser
//! 7f491c08, "Add ECDSA signature verification for curve P521"), unreleased as of 0.18.1. Once a
//! release carries it, drop this module and call `verify_signature` directly again, unless the
//! P-256 and P-384 SHA-512 combinations, which upstream still lacks, are needed.

use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use x509_parser::error::X509Error;
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_NIST_EC_P521,
    OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384, OID_SIG_ECDSA_WITH_SHA512,
};
use x509_parser::prelude::{CertificateRevocationList, X509Certificate};
use x509_parser::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};

/// Verifies the signature of `certificate` with `signer`, or with its own key when `signer` is
/// `None`.
pub(crate) fn verify_certificate_signature(
    certificate: &X509Certificate,
    signer: Option<&SubjectPublicKeyInfo>,
) -> Result<(), X509Error> {
    let signer = signer.unwrap_or_else(|| certificate.public_key());
    match certificate.verify_signature(Some(signer)) {
        Err(X509Error::SignatureUnsupportedAlgorithm) => verify_ecdsa(
            signer,
            &certificate.signature_algorithm,
            certificate.signature_value.data.as_ref(),
            certificate.tbs_certificate.as_ref(),
        ),
        result => result,
    }
}

/// Verifies the signature of `crl` with `signer`.
pub(crate) fn verify_crl_signature(
    crl: &CertificateRevocationList,
    signer: &SubjectPublicKeyInfo,
) -> Result<(), X509Error> {
    match crl.verify_signature(signer) {
        Err(X509Error::SignatureUnsupportedAlgorithm) => verify_ecdsa(
            signer,
            &crl.signature_algorithm,
            crl.signature_value.data.as_ref(),
            crl.tbs_cert_list.as_ref(),
        ),
        result => result,
    }
}

fn verify_ecdsa(
    signer: &SubjectPublicKeyInfo,
    signature_algorithm: &AlgorithmIdentifier,
    signature: &[u8],
    message: &[u8],
) -> Result<(), X509Error> {
    let algorithm = ecdsa_algorithm(signer, signature_algorithm)
        .ok_or(X509Error::SignatureUnsupportedAlgorithm)?;
    UnparsedPublicKey::new(algorithm, signer.subject_public_key.data.as_ref())
        .verify(message, signature)
        .map_err(|_| X509Error::SignatureVerificationError)
}

fn ecdsa_algorithm(
    signer: &SubjectPublicKeyInfo,
    signature_algorithm: &AlgorithmIdentifier,
) -> Option<&'static dyn VerificationAlgorithm> {
    if signer.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY {
        return None;
    }
    let curve = signer.algorithm.parameters.as_ref()?.as_oid().ok()?;
    let digest = &signature_algorithm.algorithm;

    if curve == OID_EC_P256 && *digest == OID_SIG_ECDSA_WITH_SHA512 {
        return Some(&signature::ECDSA_P256_SHA512_ASN1);
    }
    if curve == OID_NIST_EC_P384 && *digest == OID_SIG_ECDSA_WITH_SHA512 {
        return Some(&signature::ECDSA_P384_SHA512_ASN1);
    }
    if curve != OID_NIST_EC_P521 {
        return None;
    }
    if *digest == OID_SIG_ECDSA_WITH_SHA256 {
        return Some(&signature::ECDSA_P521_SHA256_ASN1);
    }
    if *digest == OID_SIG_ECDSA_WITH_SHA384 {
        return Some(&signature::ECDSA_P521_SHA384_ASN1);
    }
    if *digest == OID_SIG_ECDSA_WITH_SHA512 {
        return Some(&signature::ECDSA_P521_SHA512_ASN1);
    }
    None
}
