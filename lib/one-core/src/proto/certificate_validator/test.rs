use std::collections::HashMap;
use std::sync::Arc;

use mockall::predicate::eq;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, SigningKey,
};
use similar_asserts::assert_eq;
use time::Duration;
use x509_parser::pem::Pem;

use crate::config::core_config::KeyAlgorithmType;
use crate::error::{ErrorCode, ErrorCodeMixin};
use crate::proto::certificate_validator::{
    CertSelection, CertificateValidationOptions, CertificateValidator, CertificateValidatorImpl,
    CrlMode, Error,
};
use crate::proto::clock::DefaultClock;
use crate::proto::http_client::reqwest_client::ReqwestClient;
use crate::proto::http_client::{
    Method, MockHttpClient, Request, RequestBuilder, Response, StatusCode,
};
use crate::provider::caching_loader::android_attestation_crl::{
    AndroidAttestationCrlCache, AndroidAttestationCrlResolver,
};
use crate::provider::caching_loader::x509_crl::{X509CrlCache, X509CrlResolver};
use crate::provider::key_algorithm::provider::MockKeyAlgorithmProvider;
use crate::provider::remote_entity_storage::MockRemoteEntityStorage;
use crate::provider::remote_entity_storage::in_memory::InMemoryStorage;

#[tokio::test]
async fn test_revocation_check_uses_crl_cache() {
    const CRL_URL: &str =
        "https://ca.dev.mdl-plus.com/crl/0F483FD3C612F848B2C4DCCBF889A6EA980F5340/";

    const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
MIIDajCCAw+gAwIBAgIUPum/ISM/HNf0MmLouI/Xmo2uHpswCgYIKoZIzj0EAwIw
gZYxHDAaBgNVBAMME2NhLmRldi5tZGwtcGx1cy5jb20xCzAJBgNVBAYTAkNIMQ8w
DQYDVQQHDAZadXJpY2gxFDASBgNVBAoMC1Byb2NpdmlzIEFHMR4wHAYDVQQLDBVD
ZXJ0aWZpY2F0ZSBBdXRob3JpdHkxIjAgBgkqhkiG9w0BCQEWE3N1cHBvcnRAcHJv
Y2l2aXMuY2gwHhcNMjUwNjExMTIwNzAwWhcNMjYwNjExMDAwMDAwWjAzMR4wHAYD
VQQDDBVjZXJ0aWZpY2F0ZSB0byByZXZva2UxETAPBgNVBAoMCHByb2NpdmlzMCow
BQYDK2VwAyEAc8e6r5Y37U5taAlxw4vuYvjLze/hkU1+xfCRJHT859WjggHKMIIB
xjAfBgNVHSMEGDAWgBTwRW4F4T4leovcPb2ViJ4f4ydmmTAMBgNVHRMBAf8EAjAA
MB0GA1UdDgQWBBSwK0+7wMMas2ChH9Ohps+4YWoaqjCBygYIKwYBBQUHAQEEgb0w
gbowWwYIKwYBBQUHMAGGT2h0dHBzOi8vY2EuZGV2Lm1kbC1wbHVzLmNvbS9vY3Nw
LzBGNDgzRkQzQzYxMkY4NDhCMkM0RENDQkY4ODlBNkVBOTgwRjUzNDAvY2VydC8w
WwYIKwYBBQUHMAKGT2h0dHBzOi8vY2EuZGV2Lm1kbC1wbHVzLmNvbS9pc3N1ZXIv
MEY0ODNGRDNDNjEyRjg0OEIyQzREQ0NCRjg4OUE2RUE5ODBGNTM0MC5kZXIwWgYD
VR0fBFMwUTBPoE2gS4ZJaHR0cHM6Ly9jYS5kZXYubWRsLXBsdXMuY29tL2NybC8w
RjQ4M0ZEM0M2MTJGODQ4QjJDNERDQ0JGODg5QTZFQTk4MEY1MzQwLzAVBgNVHSUB
Af8ECzAJBgcogYxdBQECMCYGA1UdEgQfMB2GG2h0dHBzOi8vY2EuZGV2Lm1kbC1w
bHVzLmNvbTAOBgNVHQ8BAf8EBAMCB4AwCgYIKoZIzj0EAwIDSQAwRgIhAO0Grhcr
ghmzjmJo8DYBQWSKpGl2o7quVEKkUwknf09uAiEAlpyzhFx9iJ+Hgr/ITIv89e7y
STsfRXkSUfgzmbAsuDE=
-----END CERTIFICATE-----";

    let key_algorithm = MockKeyAlgorithmProvider::new();
    let mut mock_http_client = MockHttpClient::new();
    let mut mock_remote_entity_storage = MockRemoteEntityStorage::new();

    // The cache should be checked first
    mock_remote_entity_storage
        .expect_get_by_key()
        .with(eq(CRL_URL))
        .returning(|_| Ok(None));

    // If the cache is empty, the CRL should be downloaded
    mock_http_client
        .expect_get()
        .with(eq(CRL_URL))
        .returning(|_| {
            let mut client = MockHttpClient::new();
            client.expect_send().returning(|_, _, _, _, _| {
                Ok(Response {
                    body: vec![],
                    headers: Default::default(),
                    status: StatusCode(404),
                    request: Request {
                        body: None,
                        headers: Default::default(),
                        method: Method::Get,
                        url: CRL_URL.to_owned(),
                        timeout: None,
                    },
                })
            });

            RequestBuilder::new(Arc::new(client), Method::Get, CRL_URL)
        });

    let http_client = Arc::new(mock_http_client);
    let remote_entity_storage = Arc::new(mock_remote_entity_storage);
    let validator = CertificateValidatorImpl::new(
        Arc::new(key_algorithm),
        Arc::new(X509CrlCache::new(
            Arc::new(X509CrlResolver::new(Some(http_client.clone()))),
            remote_entity_storage.clone(),
            100,
            Duration::days(1),
            Duration::days(1),
        )),
        Arc::new(DefaultClock),
        Duration::minutes(1),
        Arc::new(AndroidAttestationCrlCache::new(
            Arc::new(AndroidAttestationCrlResolver::new(http_client)),
            remote_entity_storage,
            100,
            Duration::days(1),
            Duration::days(1),
        )),
    );

    let pem = Pem::iter_from_buffer(CERTIFICATE.as_bytes())
        .next()
        .unwrap()
        .unwrap();

    // The check will fail because we do not provide a mock CRL
    let _error = validator
        .check_revocation(&pem.parse_x509().unwrap(), None, CrlMode::X509)
        .await;
}

fn create_ca_cert(path_len_constraint: Option<u8>) -> (Certificate, KeyPair, CertificateParams) {
    let mut params = CertificateParams::default();
    params.is_ca = match path_len_constraint {
        Some(value) => IsCa::Ca(BasicConstraints::Constrained(value)),
        None => IsCa::Ca(BasicConstraints::Unconstrained),
    };

    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, "CA cert");
    params.distinguished_name = distinguished_name;

    params.not_before = crate::clock::now_utc()
        .checked_sub(Duration::weeks(100))
        .unwrap(); // ~2year before now
    params.not_after = crate::clock::now_utc()
        .checked_add(Duration::weeks(500))
        .unwrap(); // ~10years from now

    let keys = KeyPair::generate().unwrap();
    let cert = params.self_signed(&keys).unwrap();
    (cert, keys, params)
}

fn create_cert(
    params: &mut CertificateParams,
    issuer: &Issuer<'_, impl SigningKey>,
    issuer_params: &CertificateParams,
) -> (Certificate, KeyPair) {
    if params.key_usages.is_empty() {
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    }

    if params.distinguished_name.iter().next().is_none() {
        let mut distinguished_name = DistinguishedName::new();
        distinguished_name.push(DnType::CommonName, "test cert");
        params.distinguished_name = distinguished_name;
    }

    let parent_not_before = issuer_params.not_before;
    let parent_not_after = issuer_params.not_after;
    if params.not_before < parent_not_before {
        params.not_before = parent_not_before;
    }
    if params.not_after > parent_not_after {
        params.not_after = parent_not_after;
    }

    let keys = KeyPair::generate().unwrap();
    let cert = params.signed_by(&keys, issuer).unwrap();
    (cert, keys)
}

fn create_intermediate_ca_cert(
    path_len_constraint: Option<u8>,
    issuer: &Issuer<'_, impl SigningKey>,
    issuer_params: &CertificateParams,
) -> (Certificate, KeyPair, CertificateParams) {
    let mut params = CertificateParams::default();
    params.is_ca = match path_len_constraint {
        Some(value) => IsCa::Ca(BasicConstraints::Constrained(value)),
        None => IsCa::Ca(BasicConstraints::Unconstrained),
    };

    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, "Intermediate CA");
    params.distinguished_name = distinguished_name;

    let (cert, key) = create_cert(&mut params, issuer, issuer_params);
    (cert, key, params)
}

fn create_certificate_validator() -> CertificateValidatorImpl {
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Eddsa))
        .returning(|_| Some(Arc::new(crate::provider::key_algorithm::eddsa::Eddsa)));
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Ecdsa))
        .returning(|_| Some(Arc::new(crate::provider::key_algorithm::ecdsa::Ecdsa)));

    let crl_cache = Arc::new(X509CrlCache::new(
        Arc::new(X509CrlResolver::new(Default::default())),
        Arc::new(InMemoryStorage::new(HashMap::new())),
        100,
        Duration::minutes(1),
        Duration::minutes(1),
    ));
    let android_key_attestation_crl_cache = Arc::new(AndroidAttestationCrlCache::new(
        Arc::new(AndroidAttestationCrlResolver::new(Arc::new(
            ReqwestClient::default(),
        ))),
        Arc::new(InMemoryStorage::new(HashMap::new())),
        1,
        Duration::days(1),
        Duration::days(1),
    ));

    CertificateValidatorImpl::new(
        Arc::new(key_algorithm_provider),
        crl_cache,
        Arc::new(DefaultClock),
        Duration::minutes(1),
        android_key_attestation_crl_cache,
    )
}

#[tokio::test]
async fn validate_chain_fails_on_violation_of_root_ca_path_len_constraint() {
    let (ca_cert, ca_key, ca_params) = create_ca_cert(Some(0));
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);

    let (intermediate_cert, intermediate_key, intermediate_params) =
        create_intermediate_ca_cert(None, &ca_issuer, &ca_params);
    let intermediate_issuer = Issuer::from_params(&intermediate_params, intermediate_key);

    let (leaf_cert, _) = create_cert(
        &mut CertificateParams::default(),
        &intermediate_issuer,
        &intermediate_params,
    );

    let validator = create_certificate_validator();
    let result = validator
        .validate_chain_against_ca_chain(
            &format!("{}{}", leaf_cert.pem(), &intermediate_cert.pem()),
            &ca_cert.pem(),
            CertificateValidationOptions::full_validation(None),
            CertSelection::Leaf,
        )
        .await;

    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0250);
}

#[tokio::test]
async fn validate_chain_fails_on_violation_of_intermediate_ca_path_len_constraint() {
    let (ca_cert, ca_key, ca_params) = create_ca_cert(None);
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);

    let (first_intermediate_cert, first_intermediate_key, first_intermediate_params) =
        create_intermediate_ca_cert(Some(0), &ca_issuer, &ca_params);
    let first_intermediate_issuer =
        Issuer::from_params(&first_intermediate_params, first_intermediate_key);

    let (second_intermediate_cert, second_intermediate_key, second_intermediate_params) =
        create_intermediate_ca_cert(None, &first_intermediate_issuer, &first_intermediate_params);
    let second_intermediate_issuer =
        Issuer::from_params(&second_intermediate_params, second_intermediate_key);

    let (leaf_cert, _leaf_key) = create_cert(
        &mut CertificateParams::default(),
        &second_intermediate_issuer,
        &second_intermediate_params,
    );

    let validator = create_certificate_validator();
    let result = validator
        .validate_chain_against_ca_chain(
            &format!(
                "{}{}{}",
                leaf_cert.pem(),
                second_intermediate_cert.pem(),
                first_intermediate_cert.pem()
            ),
            &ca_cert.pem(),
            CertificateValidationOptions::full_validation(None),
            CertSelection::Leaf,
        )
        .await;

    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0250);
}

#[tokio::test]
async fn validate_chain_succeeds_when_path_len_constraints_are_satisfied() {
    let (ca_cert, ca_key, ca_params) = create_ca_cert(Some(2));
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);

    let (first_intermediate_cert, first_intermediate_key, first_intermediate_params) =
        create_intermediate_ca_cert(Some(1), &ca_issuer, &ca_params);
    let first_intermediate_issuer =
        Issuer::from_params(&first_intermediate_params, first_intermediate_key);

    let (second_intermediate_cert, second_intermediate_key, second_intermediate_params) =
        create_intermediate_ca_cert(None, &first_intermediate_issuer, &first_intermediate_params);
    let second_intermediate_issuer =
        Issuer::from_params(&second_intermediate_params, second_intermediate_key);

    let (leaf_cert, _leaf_key) = create_cert(
        &mut CertificateParams::default(),
        &second_intermediate_issuer,
        &second_intermediate_params,
    );

    let validator = create_certificate_validator();
    validator
        .validate_chain_against_ca_chain(
            &format!(
                "{}{}{}",
                leaf_cert.pem(),
                second_intermediate_cert.pem(),
                first_intermediate_cert.pem()
            ),
            &ca_cert.pem(),
            CertificateValidationOptions::full_validation(None),
            CertSelection::Leaf,
        )
        .await
        .unwrap();
}

fn anchors_of(ca_pems: &[&str]) -> HashMap<String, String> {
    ca_pems
        .iter()
        .map(|pem| {
            let parsed = Pem::iter_from_buffer(pem.as_bytes())
                .next()
                .unwrap()
                .unwrap();
            let skid = crate::mapper::x509::subject_key_identifier(&parsed.parse_x509().unwrap())
                .unwrap()
                .unwrap();
            (skid, pem.to_string())
        })
        .collect()
}

fn leaf_params_with_aki() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.use_authority_key_identifier_extension = true;
    params
}

#[tokio::test]
async fn trust_anchors_accept_chain_signed_up_to_held_anchor() {
    let (ca_cert, ca_key, ca_params) = create_ca_cert(None);
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);
    let (intermediate_cert, intermediate_key, intermediate_params) =
        create_intermediate_ca_cert(None, &ca_issuer, &ca_params);
    let intermediate_issuer = Issuer::from_params(&intermediate_params, intermediate_key);
    let (leaf_cert, _) = create_cert(
        &mut leaf_params_with_aki(),
        &intermediate_issuer,
        &intermediate_params,
    );

    super::validate_chain_against_trust_anchors(
        &create_certificate_validator(),
        &format!("{}{}", leaf_cert.pem(), intermediate_cert.pem()),
        &anchors_of(&[&ca_cert.pem()]),
        || CertificateValidationOptions::signature_and_revocation(None),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn trust_anchors_accept_intermediate_anchor() {
    let (_ca_cert, ca_key, ca_params) = create_ca_cert(None);
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);
    let (intermediate_cert, intermediate_key, intermediate_params) =
        create_intermediate_ca_cert(None, &ca_issuer, &ca_params);
    let intermediate_issuer = Issuer::from_params(&intermediate_params, intermediate_key);
    let (leaf_cert, _) = create_cert(
        &mut CertificateParams::default(),
        &intermediate_issuer,
        &intermediate_params,
    );

    super::validate_chain_against_trust_anchors(
        &create_certificate_validator(),
        &leaf_cert.pem(),
        &anchors_of(&[&intermediate_cert.pem()]),
        || CertificateValidationOptions::signature_and_revocation(None),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn trust_anchors_reject_chain_declaring_anchor_key_id_without_its_signature() {
    let (ca_cert, _ca_key, _ca_params) = create_ca_cert(None);
    let anchors = anchors_of(&[&ca_cert.pem()]);
    let real_ski = anchors.keys().next().unwrap().replace(':', "");

    // an attacker CA that claims the trusted anchor's key identifier
    let (_, forged_key, mut forged_params) = create_ca_cert(None);
    forged_params.key_identifier_method =
        rcgen::KeyIdMethod::PreSpecified(hex::decode(real_ski).unwrap());
    let forged_issuer = Issuer::from_params(&forged_params, forged_key);
    let (leaf_cert, _) = create_cert(&mut leaf_params_with_aki(), &forged_issuer, &forged_params);

    let result = super::validate_chain_against_trust_anchors(
        &create_certificate_validator(),
        &leaf_cert.pem(),
        &anchors,
        || CertificateValidationOptions::signature_and_revocation(None),
    )
    .await;

    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0211);
}

#[tokio::test]
async fn trust_anchors_reject_self_signed_leaf_even_if_it_is_an_anchor() {
    let (ca_cert, _, _) = create_ca_cert(None);

    let result = super::validate_chain_against_trust_anchors(
        &create_certificate_validator(),
        &ca_cert.pem(),
        &anchors_of(&[&ca_cert.pem()]),
        || CertificateValidationOptions::signature_and_revocation(None),
    )
    .await;

    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0244);
}

#[tokio::test]
async fn trust_anchors_reject_chain_when_no_anchor_is_held() {
    let (_ca_cert, ca_key, ca_params) = create_ca_cert(None);
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);
    let (leaf_cert, _) = create_cert(&mut leaf_params_with_aki(), &ca_issuer, &ca_params);

    let result = super::validate_chain_against_trust_anchors(
        &create_certificate_validator(),
        &leaf_cert.pem(),
        &HashMap::new(),
        || CertificateValidationOptions::signature_and_revocation(None),
    )
    .await;

    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0244);
}

#[tokio::test]
async fn trust_anchors_accept_chain_that_includes_its_anchor() {
    let (ca_cert, ca_key, ca_params) = create_ca_cert(None);
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);
    let (leaf_cert, _) = create_cert(&mut leaf_params_with_aki(), &ca_issuer, &ca_params);

    super::validate_chain_against_trust_anchors(
        &create_certificate_validator(),
        &format!("{}{}", leaf_cert.pem(), ca_cert.pem()),
        &anchors_of(&[&ca_cert.pem()]),
        || CertificateValidationOptions::signature_and_revocation(None),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn trust_anchors_accept_anchor_keyed_by_other_identifier_via_signature() {
    let (ca_cert, ca_key, ca_params) = create_ca_cert(None);
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);
    let (leaf_cert, _) = create_cert(&mut leaf_params_with_aki(), &ca_issuer, &ca_params);
    let anchors = HashMap::from([("wrong".to_string(), ca_cert.pem())]);

    super::validate_chain_against_trust_anchors(
        &create_certificate_validator(),
        &leaf_cert.pem(),
        &anchors,
        || CertificateValidationOptions::signature_and_revocation(None),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn trust_anchors_do_not_treat_leaf_sharing_issuer_dn_as_self_signed() {
    let (ca_cert, ca_key, ca_params) = create_ca_cert(None);
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);
    let mut params = leaf_params_with_aki();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "CA cert");
    params.distinguished_name = dn;
    let (leaf_cert, _) = create_cert(&mut params, &ca_issuer, &ca_params);

    super::validate_chain_against_trust_anchors(
        &create_certificate_validator(),
        &leaf_cert.pem(),
        &anchors_of(&[&ca_cert.pem()]),
        || CertificateValidationOptions::signature_and_revocation(None),
    )
    .await
    .unwrap();
}

/// A validator whose CRL downloads go to `http_client`.
pub(crate) fn certificate_validator_fetching_with(
    http_client: MockHttpClient,
) -> CertificateValidatorImpl {
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Ecdsa))
        .returning(|_| Some(Arc::new(crate::provider::key_algorithm::ecdsa::Ecdsa)));
    let http_client = Arc::new(http_client);
    CertificateValidatorImpl::new(
        Arc::new(key_algorithm_provider),
        Arc::new(X509CrlCache::new(
            Arc::new(X509CrlResolver::new(Some(http_client.clone()))),
            Arc::new(InMemoryStorage::new(HashMap::new())),
            100,
            Duration::minutes(1),
            Duration::minutes(1),
        )),
        Arc::new(DefaultClock),
        Duration::minutes(1),
        Arc::new(AndroidAttestationCrlCache::new(
            Arc::new(AndroidAttestationCrlResolver::new(http_client)),
            Arc::new(InMemoryStorage::new(HashMap::new())),
            1,
            Duration::days(1),
            Duration::days(1),
        )),
    )
}

/// A leaf with a CRL distribution point, presented without its issuer.
fn leaf_with_crl_distribution_point() -> String {
    let (_, ca_key, ca_params) = create_ca_cert(None);
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);
    let mut params = CertificateParams::default();
    // rcgen writes no extensions block for a leaf without an AKI, SAN or EKU
    params.use_authority_key_identifier_extension = true;
    params.crl_distribution_points = vec![rcgen::CrlDistributionPoint {
        uris: vec!["https://crl.example.com/issuer.crl".to_string()],
    }];
    let (leaf, _) = create_cert(&mut params, &ca_issuer, &ca_params);
    leaf.pem()
}

#[tokio::test]
async fn signature_and_validity_fetches_no_crl_for_an_unanchored_chain() {
    let mut http_client = MockHttpClient::new();
    http_client.expect_get().never();
    let validator = certificate_validator_fetching_with(http_client);

    let result = validator
        .parse_pem_chain(
            &leaf_with_crl_distribution_point(),
            CertificateValidationOptions::signature_and_validity(None),
        )
        .await;

    assert!(result.is_ok(), "{:?}", result.err());
}

#[tokio::test]
async fn signature_and_revocation_needs_the_crl_signer_in_the_chain() {
    let (_, other_key, other_params) = create_ca_cert(None);
    let crl = crl_signed_by(&Issuer::from_params(&other_params, other_key));
    let fetched = Arc::new(std::sync::Mutex::new(vec![]));
    let validator = certificate_validator_fetching_with(crl_host(200, crl, fetched.clone()));

    let result = validator
        .parse_pem_chain(
            &leaf_with_crl_distribution_point(),
            CertificateValidationOptions::signature_and_revocation(None),
        )
        .await;

    assert!(
        matches!(&result, Err(Error::CRLCheckFailed(reason)) if reason.contains("not present")),
        "{result:?}"
    );
}

/// An empty CRL, current for a day either side of now.
fn crl_signed_by(issuer: &Issuer<'_, impl SigningKey>) -> Vec<u8> {
    let now = crate::clock::now_utc();
    crl_revoking(
        issuer,
        &[],
        now - Duration::days(1),
        now + Duration::days(1),
    )
}

/// A CRL revoking the certificates with `serials`, current from `this_update` to `next_update`.
pub(crate) fn crl_revoking(
    issuer: &Issuer<'_, impl SigningKey>,
    serials: &[u64],
    this_update: time::OffsetDateTime,
    next_update: time::OffsetDateTime,
) -> Vec<u8> {
    rcgen::CertificateRevocationListParams {
        this_update,
        next_update,
        crl_number: rcgen::SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: (serials.iter())
            .map(|serial| rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(*serial),
                revocation_time: this_update,
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(issuer)
    .unwrap()
    .der()
    .to_vec()
}

fn crl_distribution_point(uri: &str) -> Vec<rcgen::CrlDistributionPoint> {
    vec![rcgen::CrlDistributionPoint {
        uris: vec![uri.to_string()],
    }]
}

/// An intermediate CA anchor with a CRL distribution point, and a leaf it issued (with one when
/// `leaf_has_crl_dp`).
fn anchor_and_leaf(leaf_has_crl_dp: bool) -> (String, String) {
    let (_, root_key, root_params) = create_ca_cert(None);
    let root = Issuer::from_params(&root_params, root_key);
    let mut anchor_params = CertificateParams::default();
    anchor_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    anchor_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    anchor_params.use_authority_key_identifier_extension = true;
    anchor_params.crl_distribution_points =
        crl_distribution_point("https://crl.example.com/root.crl");
    let (anchor, anchor_key) = create_cert(&mut anchor_params, &root, &root_params);
    let anchor_issuer = Issuer::from_params(&anchor_params, anchor_key);
    let mut leaf_params = CertificateParams::default();
    leaf_params.use_authority_key_identifier_extension = true;
    if leaf_has_crl_dp {
        leaf_params.crl_distribution_points =
            crl_distribution_point("https://crl.example.com/anchor.crl");
    }
    let (leaf, _) = create_cert(&mut leaf_params, &anchor_issuer, &anchor_params);
    (anchor.pem(), leaf.pem())
}

/// Answers every CRL download with 404 and records the URLs asked for.
fn crl_host_answering_404(fetched: Arc<std::sync::Mutex<Vec<String>>>) -> MockHttpClient {
    crl_host(404, vec![], fetched)
}

/// Answers every CRL download with `status` and `body`, recording the URLs asked for.
pub(crate) fn crl_host(
    status: u16,
    body: Vec<u8>,
    fetched: Arc<std::sync::Mutex<Vec<String>>>,
) -> MockHttpClient {
    let mut http_client = MockHttpClient::new();
    http_client.expect_get().returning(move |url| {
        fetched.lock().unwrap().push(url.to_string());
        let body = body.clone();
        let mut client = MockHttpClient::new();
        client.expect_send().returning(move |url, _, _, _, _| {
            Ok(Response {
                body: body.clone(),
                headers: Default::default(),
                status: StatusCode(status),
                request: Request {
                    body: None,
                    headers: Default::default(),
                    method: Method::Get,
                    url: url.to_owned(),
                    timeout: None,
                },
            })
        });
        RequestBuilder::new(Arc::new(client), Method::Get, url)
    });
    http_client
}

#[tokio::test]
async fn revocation_below_anchor_does_not_check_the_anchor() {
    let (anchor, leaf) = anchor_and_leaf(false);
    let fetched = Arc::new(std::sync::Mutex::new(vec![]));
    let validator = certificate_validator_fetching_with(crl_host_answering_404(fetched.clone()));

    let below_anchor = validator
        .validate_chain_against_ca_chain(
            &leaf,
            &anchor,
            CertificateValidationOptions::signature_and_revocation_below_anchor(None),
            CertSelection::Leaf,
        )
        .await;
    let whole_chain = validator
        .validate_chain_against_ca_chain(
            &leaf,
            &anchor,
            CertificateValidationOptions::signature_and_revocation(None),
            CertSelection::Leaf,
        )
        .await;

    assert!(below_anchor.is_ok(), "{:?}", below_anchor.err());
    // the anchor's own CRL is only consulted when the whole chain is checked
    assert!(
        matches!(whole_chain, Err(Error::CRLCheckFailed(_))),
        "{whole_chain:?}"
    );
    assert_eq!(
        *fetched.lock().unwrap(),
        ["https://crl.example.com/root.crl"]
    );
}

#[tokio::test]
async fn revocation_below_anchor_checks_the_certificates_under_it() {
    let (anchor, leaf) = anchor_and_leaf(true);
    let fetched = Arc::new(std::sync::Mutex::new(vec![]));
    let validator = certificate_validator_fetching_with(crl_host_answering_404(fetched.clone()));

    let result = validator
        .validate_chain_against_ca_chain(
            &leaf,
            &anchor,
            CertificateValidationOptions::signature_and_revocation_below_anchor(None),
            CertSelection::Leaf,
        )
        .await;

    // the leaf's CRL is unavailable, so its revocation status is unknown
    assert!(
        matches!(result, Err(Error::CRLCheckFailed(_))),
        "{result:?}"
    );
    assert_eq!(
        *fetched.lock().unwrap(),
        ["https://crl.example.com/anchor.crl"]
    );
}

/// A CA whose Subject Key Identifier is `ski`, whatever its key.
fn ca_with_ski(ski: &[u8]) -> (Certificate, KeyPair, CertificateParams) {
    let (_, _, mut params) = create_ca_cert(None);
    params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(ski.to_vec());
    let keys = KeyPair::generate().unwrap();
    let cert = params.self_signed(&keys).unwrap();
    (cert, keys, params)
}

#[tokio::test]
async fn no_crl_is_fetched_for_a_path_that_does_not_verify() {
    // an anchor impersonating the real issuer (same name and SKI, other key): no CRL may be
    // fetched before every link is verified
    let ski = [7u8; 20];
    let (_, root_key, root_params) = ca_with_ski(&ski);
    let (impostor, _, _) = ca_with_ski(&ski);
    let mut intermediate_params = CertificateParams::default();
    intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    intermediate_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    intermediate_params.use_authority_key_identifier_extension = true;
    let (intermediate, intermediate_key) = create_cert(
        &mut intermediate_params,
        &Issuer::from_params(&root_params, root_key),
        &root_params,
    );
    let mut leaf_params = CertificateParams::default();
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params.crl_distribution_points =
        crl_distribution_point("https://crl.example.com/intermediate.crl");
    let (leaf, _) = create_cert(
        &mut leaf_params,
        &Issuer::from_params(&intermediate_params, intermediate_key),
        &intermediate_params,
    );
    let fetched = Arc::new(std::sync::Mutex::new(vec![]));
    let validator = certificate_validator_fetching_with(crl_host_answering_404(fetched.clone()));

    let result = validator
        .validate_chain_against_ca_chain(
            &format!("{}{}", leaf.pem(), intermediate.pem()),
            &impostor.pem(),
            CertificateValidationOptions::signature_and_revocation_below_anchor(None),
            CertSelection::Leaf,
        )
        .await;

    assert!(
        matches!(result, Err(Error::CertificateSignatureInvalid)),
        "{result:?}"
    );
    assert!(fetched.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rsa_and_p384_leaf_keys_parse_only_where_verify_only_keys_are_asked_for() {
    let validator = CertificateValidatorImpl::default();
    for algorithm in [&rcgen::PKCS_RSA_SHA256, &rcgen::PKCS_ECDSA_P384_SHA384] {
        let key_pair = KeyPair::generate_for(algorithm).unwrap();
        let pem = CertificateParams::new(vec!["leaf.test".to_string()])
            .unwrap()
            .self_signed(&key_pair)
            .unwrap()
            .pem();

        // a token verifier does not match the key to the token's `alg`
        let unsupported = validator
            .parse_pem_chain(&pem, CertificateValidationOptions::no_validation())
            .await;
        assert!(unsupported.is_err(), "{algorithm:?}");

        let verify_only = validator
            .parse_pem_chain(
                &pem,
                CertificateValidationOptions::no_validation().with_verify_only_keys(),
            )
            .await
            .unwrap();
        assert!(
            verify_only.public_key.signature().is_some(),
            "{algorithm:?}"
        );
    }
}

fn p521_ca_params(common_name: &str) -> (KeyPair, CertificateParams) {
    let (_, _, mut params) = create_ca_cert(None);
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, common_name);
    params.distinguished_name = distinguished_name;
    let keys = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P521_SHA512).unwrap();
    (keys, params)
}

#[tokio::test]
async fn trust_anchors_accept_leaf_signed_by_p521_sha512_root_anchor() {
    let (ca_key, ca_params) = p521_ca_params("P-521 root CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);
    let (leaf_cert, _) = create_cert(&mut leaf_params_with_aki(), &ca_issuer, &ca_params);

    super::validate_chain_against_trust_anchors(
        &create_certificate_validator(),
        &leaf_cert.pem(),
        &anchors_of(&[&ca_cert.pem()]),
        || CertificateValidationOptions::signature_and_revocation(None),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn trust_anchors_accept_leaf_signed_by_p521_sha512_intermediate_anchor() {
    let (_, root_key, root_params) = create_ca_cert(None);
    let root_issuer = Issuer::from_params(&root_params, root_key);
    let (intermediate_key, intermediate_params) = p521_ca_params("P-521 intermediate CA");
    let intermediate_cert = intermediate_params
        .signed_by(&intermediate_key, &root_issuer)
        .unwrap();
    let intermediate_issuer = Issuer::from_params(&intermediate_params, intermediate_key);
    let (leaf_cert, _) = create_cert(
        &mut leaf_params_with_aki(),
        &intermediate_issuer,
        &intermediate_params,
    );

    super::validate_chain_against_trust_anchors(
        &create_certificate_validator(),
        &leaf_cert.pem(),
        &anchors_of(&[&intermediate_cert.pem()]),
        || CertificateValidationOptions::signature_and_revocation(None),
    )
    .await
    .unwrap();
}

#[test]
fn certificate_signature_by_p521_sha512_key_is_verified() {
    let (ca_key, ca_params) = p521_ca_params("P-521 root CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);
    let (leaf_cert, _) = create_cert(&mut leaf_params_with_aki(), &ca_issuer, &ca_params);
    let (other_key, other_params) = p521_ca_params("Other P-521 CA");
    let other_cert = other_params.self_signed(&other_key).unwrap();

    let (_, ca) = x509_parser::parse_x509_certificate(ca_cert.der()).unwrap();
    let (_, leaf) = x509_parser::parse_x509_certificate(leaf_cert.der()).unwrap();
    let (_, other) = x509_parser::parse_x509_certificate(other_cert.der()).unwrap();

    super::signature::verify_certificate_signature(&ca, None).unwrap();
    super::signature::verify_certificate_signature(&leaf, Some(ca.public_key())).unwrap();
    assert_eq!(
        super::signature::verify_certificate_signature(&leaf, Some(other.public_key())),
        Err(x509_parser::error::X509Error::SignatureVerificationError)
    );
}

#[test]
fn crl_signature_by_p521_sha512_key_is_verified() {
    let (ca_key, ca_params) = p521_ca_params("P-521 root CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let crl_der = crl_signed_by(&Issuer::from_params(&ca_params, ca_key));
    let (other_key, other_params) = p521_ca_params("Other P-521 CA");
    let other_cert = other_params.self_signed(&other_key).unwrap();

    let (_, ca) = x509_parser::parse_x509_certificate(ca_cert.der()).unwrap();
    let (_, other) = x509_parser::parse_x509_certificate(other_cert.der()).unwrap();
    let (_, crl) = x509_parser::parse_x509_crl(&crl_der).unwrap();

    super::signature::verify_crl_signature(&crl, ca.public_key()).unwrap();
    assert_eq!(
        super::signature::verify_crl_signature(&crl, other.public_key()),
        Err(x509_parser::error::X509Error::SignatureVerificationError)
    );
}
