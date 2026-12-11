use bytes::Bytes;

use soyokaze::tls;
use soyokaze::codecs::base64;
use soyokaze::types::{Body, ConnectionID, Message, Method, Port, Version};
use soyokaze::tls::Security;
use soyokaze::versions::connection::Connection;
use soyokaze::{Client, ClientConfig, Format, Handler, Identity, Request, Response, Server, ServerConfig};

/// An EC P-256 key in SEC1 (RFC 5915), as `openssl ecparam -genkey` writes it.
const EC_SEC1: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIHyYjIFy/CCe4TwdFelEv7GTH+7AY2VKDO3gDwAMTvzzoAoGCCqGSM49
AwEHoUQDQgAEpiwYdctR4uKgpGUmlR3HliQLGYfZtUrfBCaA77URgnedOTE8AziK
vbz6kBDdCEd6krzz10hZYC6t+eyfRrNecg==
-----END EC PRIVATE KEY-----
";

/// The self-signed certificate that goes with [`EC_SEC1`].
const LEAF: &str = "\
-----BEGIN CERTIFICATE-----
MIIBhjCCAS2gAwIBAgIUKveDsAApkVlgjHPF3D4GbSwirygwCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNc295b2themUudGVzdDAgFw0yNjA4MDIxNzUzMTFaGA8yMTI2
MDcwOTE3NTMxMVowGDEWMBQGA1UEAwwNc295b2themUudGVzdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABKYsGHXLUeLioKRlJpUdx5YkCxmH2bVK3wQmgO+1EYJ3
nTkxPAM4ir28+pAQ3QhHepK889dIWWAurfnsn0azXnKjUzBRMB0GA1UdDgQWBBQm
WKtlF4GuC7aNtmL8yt0rh/wiwDAfBgNVHSMEGDAWgBQmWKtlF4GuC7aNtmL8yt0r
h/wiwDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIBRwzGjXaBnQ
XDJOnnrX9dO/RRyqVVKYeVHaTAv/1uqAAiAQZTRqjcuCBK5ls3CqHHQOxQaegDP2
H+mvYUXE+GqDIw==
-----END CERTIFICATE-----
";

/// An RSA key in PKCS#1 (RFC 8017), as `openssl genrsa -traditional` writes it.
const RSA_PKCS1: &str = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEpQIBAAKCAQEA2SuFqD1HOmLN+GbT4BrBrz286ltwsN4os0QxHEGqlg72Tcsb
gnoaWoEJ5Uc+R5zQDl75vjaFaH6AoxyIeGrk1SBj9OqcSODMokw3p5fbRu9JF2p4
zOFdu+5rMOubYtmeXG6vlG1xisS0rv+DseeVb3TIhdPeFEliEvAIQMuK7QXwAlCK
XEGMxJSQNoC78vGUZikO6phi26RQGJeCSo++CvFmf932TyaO1u/dBGNomQZhACER
o3xfnGOlkwjSpee/1kFfw58Jht8ZJGLtueD9WkS1Kwx2lygg81nDjzL6nrTkT4ZN
dyKTuWC7f3JNmdhhe7xKzalTFXjJcwAHzKRkoQIDAQABAoIBADIWKpZZw7LAlPaE
aLtYEHGlUIvQmRYBtutZf+YfcwN24fGhNXALT0auWiTqIIANt6KI3xqyomQuQObd
rs/u/2X0OXmEHpVkW23XHELn8CfVCkt/P+so0yCD5W779/N9c1uoH5ChCT3TDkUK
I0qFud5h1dmfuql9H0R03cJr71eoySFlBNDF/nxLuzw9x/iHRVkmTpwUnorUBhNx
J5CHHNdjfk96gk1jn6wFdeZHV93YIWR5gSHkW7XbBKSPPpXN1CF9Eq7rQk7k9att
aQGmoidgT9yFyFJEzfEzLlmPFfMW2pb33WHGxxRfp2HsrKQ7SfTAcdCKNiChHAnq
hioTru0CgYEA8BSqt6woAYBOmmTbtnJ+BuLpv2dAVXVBV3tPmIjridSLflOUK63z
CLFWWAvzOsJhpNfYFWNus2sHPqgbXFGUkbjjoTHw6uU8DK4RAzdx0OH2DcvhN35c
//ZO6YRBuBybOo24VBBwP1SBrSP1N/kJLC/zY5tHrxT9WRguOOFqOS8CgYEA55Hz
BHf9x7npqZqMgqSF0BE3sW9nywRYwob4obrA7Cv1lkixwOA1HXMRAo+2t+vQh5NC
gVU//6dhnDDt6sTp8+oYUUaiU+l6dWEUcesXzMswKdsVsESOWyHpaL1l9nnSS/sc
b8L/4sMpwGeDRhYDa9T3Wej+ZYH6IcR6lRHHKy8CgYEAk42wKvjVEa8hIEUywFx3
1pWp4ih8YsmRIko4bmBgmzKVlUua+omLoGEV10Fo+Uk0qBK8zNBy3jS+nCTHxCKj
tDg1NwIxtryy/nwRGq/99Mqb5njS779rOynP8DeICLcUNJWbn5cG1fWDSb2a3g7i
M1U5OpPaJ+I3n4V8CxuHpKMCgYEAgBKSS0hpzUqfVrQpPh/r+hVrrfClgPzYck3f
uOLmzDfLzeBKnxfhiHYZVEdTkQkU/caOI6WYjbZvH8lX7F4X3lT8OgdMxAf/OGgG
vLJ/KT6/VobayfBAo1pwEwOdHuJlUqyBH7bDexDhSI53Zg3KuprAarOX72AhjQdz
nHqGovUCgYEA7I1ui7o4seTBkJvhLLsw4PVhkr5Bz6yPAVX4/vS2NnUJGiEdYJdv
xESWfbkJCe05GlmVMpSdFAdsPktqfJVd5TBtuk77U/N0D8Ukw1unlQ6tpO5QGhdW
ZOt+o+NqXZflu3bBUSWqIJXMHtI75kc9TmCVowSl85NGlva3sFKTwbg=
-----END RSA PRIVATE KEY-----
";

/// [`EC_SEC1`] wrapped as an encrypted PKCS#8 (RFC 5958) under `secret`.
const EC_PKCS8_ENCRYPTED: &str = "\
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBCH4/sypM0xae3VzlDf
pJHpAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQMzvQxYERHJkbvcX3
Rc1KKwSBkG1pq7QqEsHdhMCCw8+t2mHU8jjKUPmr8JCbE8qRiC1HE7TRJGqeueSg
1pCbU808yk04QvNTn29dS4pcQqkt1CQ5HHG/3UVpREO1DMBJt9mk6Tl0lbnFXPu/
OX3InOHdgNGBp33I6ACxjwdSN0UWt/c0UVYrGMg8/wX5UHCcj1V4+IG7PEJIBKS4
T65YDPy2Ig==
-----END ENCRYPTED PRIVATE KEY-----
";

/// [`LEAF`] and [`EC_SEC1`] in one PKCS#12 (RFC 7292) archive, under `secret`.
const BUNDLE_PKCS12: &str = "MIIENAIBAzCCA+IGCSqGSIb3DQEHAaCCA9MEggPPMIIDyzCCAnoGCSqGSIb3DQEHBqCCAmswggJnAgEAMIICYAYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBCUNEC4zEmJ41N3Vl7AiXsGAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQACuXWr08LYQwgkkWasN97ICCAfDjCOsreOnVAEyCQaRHOfFyigp7nhgtEkmmc80jdI+DS+J5uvq6FuX9ewLLkC0aXWsrkSff5B5/wi00iosHcwwrU8ZPUfXJuEmcu01ayRWsv9nyl5rTjV5gduy6vSRJbQvqqDozAcx/ndjNxK5dODYXF7FqB5mVUAQ6vZVUlTKxZuIsxA/CiL0AjR7sEpiLrSkKnbb37NIYcxcLJyXg9tkYinwbIJQV5IymWCaHlZgjOtoZipnXx/gLKdp/e9OdgmXsg2ThZBM3/s0sXqF/Y3SzzsAaR4SV8qzKFGxyu0FcOBN6V8hHZNaHq6YS2MXxKVij8ARB58xWyWTz4gSwpNSd8QhnP9BDiOeFbBiRB/qshMPuXYOGUOseq7FmQicYdZ4XZxzMn49K2W1Vo/jgS+/AsUe/bXJTGuEW1XC0vfdyX47QYF0G8DSgQ4qFCR1HXB6aVgKIi77O66AT0GUODVzK5ldLUzWa8//jTwYGyDFjxRTNG5XMRq1pSiIKI7xlo0DOUvsDke85eA2qj295VkWpv+sRS6jy3Ig4xsVRQ5Y2SKHEswUjovwuyF5RYlsD8I/RYUY2sBs4Wsnn+os0Pc1tcnK4nb7OLltGeI98Mkl3GiM0xKyYYCXagnTA0AGwCYfC+Y5B8PzKy9YPStu7sSToMIIBSQYJKoZIhvcNAQcBoIIBOgSCATYwggEyMIIBLgYLKoZIhvcNAQwKAQKggfcwgfQwXwYJKoZIhvcNAQUNMFIwMQYJKoZIhvcNAQUMMCQEEKAsi4EivbMUocEi74jx9lQCAggAMAwGCCqGSIb3DQIJBQAwHQYJYIZIAWUDBAEqBBBocVMTYO7KlAzy38H7eARnBIGQse55ck7FveNIyH8mfq9hWFvwwCUQO0+0Sm5PER3eiZ7sbB8Vxyp/kU/GMtaTE7SWVZYl46EGhUFGh4NC9aczKDJjEjf7IKZ5Uj6frVZ3bTto3eHOmNVQ21Mg4viZxEwfvpybAwQu2PHNRIkln7CfgRW9K29DGslnta21htGmtJ864zOPMWkU8xXQW/UDTNVnMSUwIwYJKoZIhvcNAQkVMRYEFPjOZP2g2vegnGxrqGWEoGKbSsZCMEkwMTANBglghkgBZQMEAgEFAAQgenvVTsPaX4oOFa9bpBD5N1dtUcv+Q9BzPBNB346N6GoEELbCNsnlWqYbZLOG7mAQo+ICAggA";

/// A CA, and [`EC_SEC1`]'s certificate reissued under it.
const CA: &str = "\
-----BEGIN CERTIFICATE-----
MIIBgzCCASmgAwIBAgIUcRHrCPtovUoYigALx9j5Yk8OfjEwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLc295b2themUuY2EwIBcNMjYwODAyMTgwMjQ3WhgPMjEyNjA3
MDkxODAyNDdaMBYxFDASBgNVBAMMC3NveW9rYXplLmNhMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAE+06AjUgXRUCjcIOi6N8cEU6IwdB6qn8ifnFCoPtsG3Z2Q4lM
nDdo+6pGs2FZUMPwKTBApVI6Zd0YHiM6RDm5jKNTMFEwHQYDVR0OBBYEFAoy50Kj
A1FHPifMxw2qUbgUkkswMB8GA1UdIwQYMBaAFAoy50KjA1FHPifMxw2qUbgUkksw
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgPkeOB/nmdAYP+3M+
WdqpsvU05uyn71De7V/fOLRvdCkCIQCciBvuZwKGte8/P3SMHlbyUszd1icYFv6P
qGSiWB6Ygg==
-----END CERTIFICATE-----
";

const SIGNED_LEAF: &str = "\
-----BEGIN CERTIFICATE-----
MIIBczCCARqgAwIBAgIUb5V3kbln3c5IrGP8yMzlqMTblUowCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLc295b2themUuY2EwIBcNMjYwODAyMTgwMjQ3WhgPMjEyNjA3
MDkxODAyNDdaMBgxFjAUBgNVBAMMDXNveW9rYXplLnRlc3QwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAASmLBh1y1Hi4qCkZSaVHceWJAsZh9m1St8EJoDvtRGCd505
MTwDOIq9vPqQEN0IR3qSvPPXSFlgLq357J9Gs15yo0IwQDAdBgNVHQ4EFgQUJlir
ZReBrgu2jbZi/MrdK4f8IsAwHwYDVR0jBBgwFoAUCjLnQqMDUUc+J8zHDapRuBSS
SzAwCgYIKoZIzj0EAwIDRwAwRAIgYGNLwCa845/C7j8dZJkE41u9Kkyuqblwq+b9
YZyOi3MCID6xOnLgxJEM7q/NTM1B2mSKOi2yBFeypvm46h50NIgi
-----END CERTIFICATE-----
";

/// [`SIGNED_LEAF`], [`CA`] and [`EC_SEC1`] in one archive, under `secret`.
const CHAINED_PKCS12: &str = "MIIF1AIBAzCCBYIGCSqGSIb3DQEHAaCCBXMEggVvMIIFazCCBBoGCSqGSIb3DQEHBqCCBAswggQHAgEAMIIEAAYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBCtNbR/QpbSxPTBghkVkdfWAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQfP9lCC3bU8nb4KO+j5MnjoCCA5AmEo6UEOh+DNTROCedBAwQuzsgVUrED/FMwr8hO4gmeCvgjuAQMBjDay0aaJaZqO2nAA/a+/gVGMjyc2IqLlIIfucisZMFh5qnBu0mL2FhUljbdbm+F1rXMku1+VUgWvH9xvUbk4LEDST7EzbsIYDFZcYBxSHXwt5hGSXck7gUcRmNK23FUMvL3XK6/1cW7g7E0JQd5FLh47JH2uyOJ0yUKX1jFkMVhP12b8+O9WaNPy17i7M2YU20KSWTrVL7CZNVNbzDF+LgKiy5muhZwP0HD/QNw8gRvqqTlCOk8hK9O765OxOe11+lFI+rST96qxKTjtkzzlsBcs7ajj8Xv/ie3+AbGry5qdSTGX9755xcyxp1o7m89NdV9qpDxzNeHH4Wqj8tfK2L8WbjV4UYB6rOwM3VQzNdPOf+B0CFKPetT24MQO2bCkclTN34AYuBHjo6RPqqTt+/zAdBGRcEj/+0MURvy4Mv/IlTpTroKFqws6mrqh9/ANYmv9F5q7nVL2dgRQ48r4+xB4Yex+0uW6Ki5uSy6forp22YQFkDUENext/PMjQ39ustl9V31+nk+kb7w2SUPoN4+D62t7o4ZuDYB3tjb3PzF4c9qTdgOoIpH1TBP9kVFti5kTRiFUXm9AAg/bZnK6qZocNwMnRQ+abZZb/tI0e+rxIIsDDULBctWKxhOWzEphv6kIPtYX1RHjkMhYeVEqITQKQ9jUVYWdFX/nAmVwEil4Bpe6WbhPPLD8IwK8HGin2W6oH88u+sNtoLCk7hCcV52VYXz/eA3nTU2u9ZNaFf6UKxj6cdePsDg235YZckkj1ZJSa2beiOiLdcSMchpN5DpNs/7WLr6YbzwghzQnK/nEi4oH35frZ+WOHm0sIgaOKn/u8aj16cOkllQbYBBBaSGZMqKlnYZ6Rdk/lNZ6VorP7lGZftwSQvR+g0dLlkMPBM7RlQ5HGPIosm4/edEbLqXHlx/MuQz42NzGKlDiW3QWcgNoMTRqsXd7A4cySyhbYHsmmttM0cHk88u9Yf6MyewaGKkhsPbDZBtgXpp9PMAuvaIA1fiZACIHxOTfiDdDUaG4J4vp3hJXwBV1IrhVTk2GNlO69S2I4ZKI1SGqopSQAeUUpc2209Z6c4N4R9Sjy3Ddosh19AFlDk+GKSbAOitCYKbJCuvRmHA/ca3GD5oKYqy6Et4BuJqdhMS/uDEiZ+UMxzbuLH7tEwggFJBgkqhkiG9w0BBwGgggE6BIIBNjCCATIwggEuBgsqhkiG9w0BDAoBAqCB9zCB9DBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQriyQnUg2AW4qO+/g3cmkWAICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEOdZLFwP6KdXK22acvADUPcEgZBRbGGb6uG1DUSp4vbUqoHT7qcUV7rU5hCU14HRc+33RX2vOPbf536En+kYEzdLmHZrXhmX38DhuL8p5PjW5WFFPpfwgYhDVE5jlGo7yp1lXpWbSFB6ivwY/cQ0Bd9mTlRFxL9+p+6cdq6QjP1zfNlxIhvUWtalm4Jpqz1CNAyWXAG2yz2jxAvcY5mUECC08VsxJTAjBgkqhkiG9w0BCRUxFgQUzBCM1pI+Ur5aM/KhDc/fW+jeJI0wSTAxMA0GCWCGSAFlAwQCAQUABCD7s/zfgXrKgjf6+yB7hKxyajeXMiEU5kE59Zwm6JjS4QQQ481FRZ9RHZAXUnvDsTVlOQICCAA=";

/// [`LEAF`] with no key beside it, which is a legal archive but no identity.
const CERT_ONLY_PKCS12: &str = "MIICtwIBAzCCAmUGCSqGSIb3DQEHAaCCAlYEggJSMIICTjCCAkoGCSqGSIb3DQEHBqCCAjswggI3AgEAMIICMAYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBBxrYPGovDnKH+FkiznOS9RAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQluh2vzqEpOvhVKQ+2dWbqICCAcADFHowhPVYVBWwSKuj3AaJjPiHdfXT6THM22sccc+3usi0EzOt+HWYBS5Oi22iiOoTenFthAS0BfxG2nCIHd3onlmfL5pHNfl5keXDMYpjHI/o1Cs3Zb+VdzSOJvKvDRkgYZM+ISZ1/Uc55kIsOs3xZQnxZJZEptmIeNojZowIaxzriB6PLywxVhwDkK7Ga0XZ5uQDuNzDj5Ni+crD1jGJMJpWwgif6ofJAOKOoHmOpwOCFN629lKAhRGfMJR51cfbo2xveHjpQi8MiRehloAaOCZwNKsU0mBzLzxNFOkalPFJCesPhf1j/54gpwi+UUCkr3DWcK1P5ZsA1XKDiFb4KTTHtAygQ/CeTvkCpb2wVDTh6J2MMX73uUs+QOWDOyTfhUtZXtUY2uGfVqvsE8uOK96hPRSNtsmoWQTztcqogkDZX8YMF1xPAo/JUkixWi6dtcR4xwIX1FUj5/jXKSwESG6BMD/L3D6dsx9nWQ6AG7IQUt2w1FfHw7pVIomcUND5k4piVZ0MeIH9vVs2jk6jVfKKC2v9H7OSVvi4rvmXnWWCox/nJ79v0b6ayMI2w2BO80AY6hP/Bzww2mzfOAGmMEkwMTANBglghkgBZQMEAgEFAAQgSRF2pBvdxCN41UDObMTFIumyMo6pI6HWj5IQJ0l7IkwEEKaDgvvbWmhRhi3IQ0tlSJUCAggA";

/// The DER a PEM section carries, so one piece of test material serves both.
///
/// This is the RFC 7468 encoding in reverse: drop the encapsulation
/// boundaries, run the lines together and undo the Base64.
fn der(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .skip_while(|line| !line.starts_with("-----BEGIN"))
        .skip(1)
        .take_while(|line| !line.starts_with("-----END"))
        .collect();

    base64::decode(&body).expect("the test material is not PEM")
}

/// A freshly issued certificate and its key, in both formats.
struct Issued {
    certificate_pem: String,
    certificate_der: Vec<u8>,
    key_pem: String,
    key_der: Vec<u8>,
}

fn issue(name: &str) -> Issued {
    // rcgen 0.14.11 changed KeyPair::generate() to prefer P-384 over P-256. These tests reason
    // about a P-256 key (signature-algorithm lists, curve mismatches), so the curve is pinned.
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("no key");
    let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
        .expect("no certificate parameters")
        .self_signed(&key)
        .expect("no certificate");

    Issued {
        certificate_pem: cert.pem(),
        certificate_der: cert.der().to_vec(),
        key_pem: key.serialize_pem(),
        key_der: key.serialize_der(),
    }
}

/// The DER of every certificate in a parsed chain, for comparing chains.
fn chain_der(chain: &[boring::x509::X509]) -> Vec<Vec<u8>> {
    chain.iter().map(|certificate| certificate.to_der().expect("a parsed certificate did not re-encode")).collect()
}

#[test]
fn a_format_is_told_from_the_first_byte_that_is_not_whitespace() {
    assert_eq!(Format::SEQUENCE, 0x30);

    for pem in [LEAF, EC_SEC1, RSA_PKCS1, EC_PKCS8_ENCRYPTED] {
        assert_eq!(Format::of(&der(pem)), Format::DER, "DER was not recognised");
        assert_eq!(Format::of(pem.as_bytes()), Format::PEM, "PEM was not recognised");
        assert_eq!(der(pem)[0], Format::SEQUENCE, "the test material is not a DER SEQUENCE");
    }

    assert_eq!(Format::of(&base64::decode(BUNDLE_PKCS12).expect("the archive is not Base64")), Format::DER);
}

#[test]
fn pem_is_recognised_when_something_precedes_its_armour() {
    let described = format!("Subject: CN=soyokaze.test\nIssuer: CN=soyokaze.test\n\n{LEAF}");
    assert_eq!(Format::of(described.as_bytes()), Format::PEM);
    assert_eq!(tls::Format::certificates(described.as_bytes()).expect("described PEM did not parse").len(), 1);

    let indented = format!("\n\n\t{LEAF}");
    assert_eq!(Format::of(indented.as_bytes()), Format::PEM);
}

#[test]
fn a_certificate_reads_the_same_from_der_and_from_pem() {
    let from_der = tls::Format::certificates(&der(LEAF)).expect("the DER certificate did not parse");
    let from_pem = tls::Format::certificates(LEAF.as_bytes()).expect("the PEM certificate did not parse");

    assert_eq!(chain_der(&from_der).len(), 1, "one DER blob carries exactly one certificate");
    assert_eq!(chain_der(&from_der), chain_der(&from_pem));
}

#[test]
fn a_pem_bundle_carries_every_certificate_in_the_order_written() {
    let issued: Vec<Issued> = ["leaf.test", "intermediate.test", "root.test"].map(issue).into_iter().collect();
    let bundle: String = issued.iter().map(|one| one.certificate_pem.as_str()).collect();

    let parsed = tls::Format::certificates(bundle.as_bytes()).expect("the bundle did not parse");
    let expected: Vec<Vec<u8>> = issued.iter().map(|one| one.certificate_der.clone()).collect();

    assert_eq!(chain_der(&parsed), expected);
}

#[test]
fn a_pem_blob_holding_a_key_beside_its_chain_reads_as_the_chain() {
    let together = format!("{EC_SEC1}{LEAF}");
    let parsed = tls::Format::certificates(together.as_bytes()).expect("the combined file did not parse");

    assert_eq!(chain_der(&parsed), vec![der(LEAF)]);
}

#[test]
fn a_pem_blob_with_no_certificate_is_refused() {
    assert!(tls::Format::certificates(EC_SEC1.as_bytes()).is_err(), "a key alone is not a chain");
    assert!(tls::Format::certificates(b"not a certificate").is_err());
    assert!(tls::Format::certificates(b"").is_err());
}

#[test]
fn a_der_blob_that_is_not_a_certificate_is_refused() {
    assert!(tls::Format::certificates(&der(EC_SEC1)).is_err(), "a key is not a certificate");
    assert!(tls::Format::certificates(&[Format::SEQUENCE, 0x01, 0x00]).is_err());
}

#[test]
fn a_chain_may_be_split_across_blobs_in_any_mixture_of_formats() {
    let leaf = issue("leaf.test");
    let intermediate = issue("intermediate.test");
    let root = issue("root.test");

    let bundled = format!("{}{}", intermediate.certificate_pem, root.certificate_pem);
    let mixed = vec![leaf.certificate_der.clone(), bundled.into_bytes()];
    let apiece = vec![
        leaf.certificate_pem.clone().into_bytes(),
        intermediate.certificate_der.clone(),
        root.certificate_pem.clone().into_bytes(),
    ];

    let expected = vec![leaf.certificate_der, intermediate.certificate_der, root.certificate_der];

    assert_eq!(chain_der(&tls::Format::certificate_list(&mixed).expect("the mixed chain did not parse")), expected);
    assert_eq!(chain_der(&tls::Format::certificate_list(&apiece).expect("the split chain did not parse")), expected);
}

#[test]
fn a_key_reads_the_same_from_der_and_from_pem() {
    let pkcs8 = issue("localhost");

    for (pem, der) in [(pkcs8.key_pem.as_str(), pkcs8.key_der.clone()), (RSA_PKCS1, der(RSA_PKCS1)), (EC_SEC1, der(EC_SEC1))] {
        let from_der = tls::Format::private_key(&der).expect("the DER key did not parse");
        let from_pem = tls::Format::private_key(pem.as_bytes()).expect("the PEM key did not parse");

        assert_eq!(
            from_der.public_key_to_der().expect("the DER key did not re-encode"),
            from_pem.public_key_to_der().expect("the PEM key did not re-encode"),
            "the two encodings gave different keys",
        );
    }
}

#[test]
fn one_file_holding_a_certificate_and_its_key_serves_as_both() {
    let combined = format!("{LEAF}{EC_SEC1}");

    let chain = tls::Format::certificates(combined.as_bytes()).expect("the chain did not parse");
    assert_eq!(chain_der(&chain), vec![der(LEAF)]);

    let key = tls::Format::private_key(combined.as_bytes()).expect("the key did not parse");
    let expected = tls::Format::private_key(EC_SEC1.as_bytes()).expect("the reference key did not parse");
    assert_eq!(
        key.public_key_to_der().expect("the combined key did not re-encode"),
        expected.public_key_to_der().expect("the reference key did not re-encode"),
    );
}

#[test]
fn an_encrypted_key_is_refused_rather_than_guessed_at() {
    assert!(tls::Format::private_key(EC_PKCS8_ENCRYPTED.as_bytes()).is_err());
    assert!(tls::Format::private_key(&der(EC_PKCS8_ENCRYPTED)).is_err());
}

#[test]
fn a_blob_that_is_not_a_key_is_refused() {
    assert!(tls::Format::private_key(LEAF.as_bytes()).is_err(), "a certificate is not a key");
    assert!(tls::Format::private_key(&der(LEAF)).is_err());
    assert!(tls::Format::private_key(b"").is_err());
}

#[test]
fn a_pkcs12_archive_gives_back_the_certificate_and_key_it_carries() {
    let archive = base64::decode(BUNDLE_PKCS12).expect("the archive is not Base64");
    let identity = Identity::from_pkcs12(&archive, "secret").expect("the archive did not open");

    let chain = identity.chain().expect("the chain did not parse");
    assert_eq!(chain_der(&chain), vec![der(LEAF)], "the leaf did not come back");

    let key = identity.private_key().expect("the key did not parse");
    let expected = tls::Format::private_key(EC_SEC1.as_bytes()).expect("the reference key did not parse");
    assert_eq!(
        key.public_key_to_der().expect("the archived key did not re-encode"),
        expected.public_key_to_der().expect("the reference key did not re-encode"),
        "the archive gave back a different key",
    );
}

#[test]
fn a_pkcs12_archive_gives_its_leaf_first_and_never_twice() {
    let archive = base64::decode(CHAINED_PKCS12).expect("the archive is not Base64");
    let identity = Identity::from_pkcs12(&archive, "secret").expect("the archive did not open");

    let chain = identity.chain().expect("the chain did not parse");
    assert_eq!(chain_der(&chain), vec![der(SIGNED_LEAF), der(CA)]);
}

#[test]
fn a_pkcs12_archive_will_not_open_under_the_wrong_passphrase() {
    let archive = base64::decode(BUNDLE_PKCS12).expect("the archive is not Base64");

    assert!(Identity::from_pkcs12(&archive, "").is_err());
    assert!(Identity::from_pkcs12(&archive, "wrong").is_err());
    assert!(Identity::from_pkcs12(b"not an archive", "secret").is_err());
}

#[test]
fn a_pkcs12_archive_carrying_no_key_is_refused() {
    let archive = base64::decode(CERT_ONLY_PKCS12).expect("the archive is not Base64");

    assert!(Identity::from_pkcs12(&archive, "secret").is_err());
}

#[derive(Clone)]
struct Echo;

impl Handler for Echo {
    async fn on_request(&self, _request: Request) -> Response {
        Response::new(200).with_body(Bytes::from_static(b"Hello, World!"))
    }
}

fn exchange(identity: Identity, roots: Vec<Vec<u8>>, version: Version, port: Port) -> Message {
    let server = Server::new(ServerConfig { versions: vec![version], identity: Some(identity), ..ServerConfig::default() });

    let cluster = server.run(Echo, std::slice::from_ref(&port), 1).expect("the port did not open");
    let address = cluster.address().expect("the cluster has no address");

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    let response = runtime.block_on(async move {
        let client = Client::new(ClientConfig { versions: vec![version], roots: Some(roots), ..ClientConfig::default() });

        let target = match port {
            Port::QUIC(_) => Port::QUIC(address.port()),
            _ => Port::TCP(address.port()),
        };

        let mut connection = client.connect("localhost", target).await.expect("the client could not reach the server");
        let request = Message::request(Method::GET, "/index.html", version);

        let response = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request))
            .await
            .expect("the server did not answer")
            .expect("the exchange failed");

        connection.close().await;
        response
    });

    cluster.close(Some(1.0));
    response
}

#[test]
fn a_pem_identity_and_a_pem_root_serve_tls() {
    let issued = issue("localhost");

    let identity = Identity::new(vec![issued.certificate_pem.into_bytes()], issued.key_pem.into_bytes());
    let response = exchange(identity, vec![issued.certificate_der], Version::V2_0, Port::TCP(0));

    assert_eq!(response.status_code, Some(200));
    assert_eq!(response.body.as_ref().and_then(Body::inline), Some(Bytes::from_static(b"Hello, World!")));
}

#[test]
fn a_pem_identity_and_a_pem_root_serve_quic() {
    let issued = issue("localhost");

    let identity = Identity::new(vec![issued.certificate_pem.clone().into_bytes()], issued.key_pem.into_bytes());
    let response = exchange(identity, vec![issued.certificate_pem.into_bytes()], Version::V3_0, Port::QUIC(0));

    assert_eq!(response.status_code, Some(200));
    assert_eq!(response.body.as_ref().and_then(Body::inline), Some(Bytes::from_static(b"Hello, World!")));
}

/// RFC 8446 §4.1.2: TLS 1.3 puts 0x0304 in the `supported_versions` extension,
/// which is what a session reports as its version.
const TLS_1_3: u16 = 0x0304;

#[test]
fn a_message_over_tls_carries_what_the_handshake_settled() {
    for version in [Version::V1_1, Version::V2_0] {
        let issued = issue("localhost");
        let identity = Identity::new(vec![issued.certificate_pem.into_bytes()], issued.key_pem.into_bytes());
        let response = exchange(identity, vec![issued.certificate_der], version, Port::TCP(0));

        assert!(response.security.tls, "{version}: a message over TLS must say so");
        assert!(response.security.secure, "{version}: a message over TLS is a secure one");
        assert!(!response.security.quic, "{version}: TLS over TCP is not QUIC");
        assert_eq!(response.security.quic_version, None, "{version}: there is no QUIC version without QUIC");

        assert_eq!(
            response.security.tls_version.map(|version| version.0),
            Some(TLS_1_3),
            "{version}: the negotiated TLS version must be reported as its wire code",
        );
        assert!(response.security.tls_cipher.is_some(), "{version}: the negotiated cipher suite must be reported");
        assert!(response.security.tls_group.is_some(), "{version}: the negotiated named group must be reported");

        assert!(!response.security.early_data, "{version}: nothing was sent as early data");
    }
}

#[test]
fn a_message_over_quic_carries_the_quic_version_and_the_tls_it_mandates() {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_pem.clone().into_bytes()], issued.key_pem.into_bytes());
    let response = exchange(identity, vec![issued.certificate_pem.into_bytes()], Version::V3_0, Port::QUIC(0));

    assert!(response.security.quic, "a message over QUIC must say so");
    assert!(response.security.secure, "QUIC is secure by construction");
    assert_eq!(response.security.quic_version, Some(quiche::PROTOCOL_VERSION), "the negotiated QUIC version must be reported");

    // RFC 9001 §4.2: QUIC version 1 admits no TLS older than 1.3.
    assert!(response.security.tls, "QUIC carries TLS within it");
    assert_eq!(response.security.tls_version.map(|version| version.0), Some(TLS_1_3));
}

#[test]
fn a_message_over_plaintext_carries_nothing_underneath() {
    let server = Server::new(ServerConfig { versions: vec![Version::V1_1], ..ServerConfig::default() });
    let cluster = server.run(Echo, &[Port::TCP(0)], 1).expect("the port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    let response = runtime.block_on(async move {
        let client = Client::new(ClientConfig { versions: vec![Version::V1_1], secure: false, ..ClientConfig::default() });
        let mut connection = client.connect("127.0.0.1", Port::TCP(port)).await.expect("the client could not reach the server");

        let response = client
            .request(&mut connection, Message::request(Method::GET, "/index.html", Version::V1_1))
            .await
            .expect("the exchange failed");

        connection.close().await;
        response
    });

    cluster.close(Some(1.0));

    assert!(!response.security.tls, "there is no TLS under a plaintext connection");
    assert!(!response.security.secure);
    assert!(!response.security.quic);
    assert_eq!(response.security.tls_version, None);
    assert_eq!(response.security.tls_group, None);
    assert_eq!(response.security.tls_cipher, None);
    assert_eq!(response.security.quic_version, None);
    assert!(!response.security.early_data);
}

#[test]
fn a_connection_reports_the_same_facts_it_stamps_on_its_messages() {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_pem.into_bytes()], issued.key_pem.into_bytes());

    let server = Server::new(ServerConfig { versions: vec![Version::V1_1], identity: Some(identity), ..ServerConfig::default() });
    let cluster = server.run(Echo, &[Port::TCP(0)], 1).expect("the port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    let (security, response) = runtime.block_on(async move {
        let client = Client::new(ClientConfig {
            versions: vec![Version::V1_1],
            roots: Some(vec![issued.certificate_der]),
            ..ClientConfig::default()
        });

        let mut connection = client.connect("localhost", Port::TCP(port)).await.expect("the client could not reach the server");
        let security = connection.security();

        let response = client
            .request(&mut connection, Message::request(Method::GET, "/index.html", Version::V1_1))
            .await
            .expect("the exchange failed");

        connection.close().await;
        (security, response)
    });

    cluster.close(Some(1.0));

    let mut stamped = Message::response(0, Version::V1_1);
    stamped.security = security;

    assert_eq!(stamped.security.tls, response.security.tls);
    assert_eq!(stamped.security.secure, response.security.secure);
    assert_eq!(stamped.security.tls_version, response.security.tls_version);
    assert_eq!(stamped.security.tls_group, response.security.tls_group);
    assert_eq!(stamped.security.tls_cipher, response.security.tls_cipher);
    assert_eq!(stamped.security.quic, response.security.quic);
    assert_eq!(stamped.security.quic_version, response.security.quic_version);
    assert_eq!(stamped.security.early_data, response.security.early_data);
}

#[test]
fn a_plaintext_transport_is_what_the_default_security_stands_for() {
    let mut message = Message::response(200, Version::V1_1);
    message.security.tls = true;
    message.security.secure = true;
    message.security.quic = true;

    message.security = Security::default();

    assert!(!message.security.tls, "the default stands for nothing underneath, and says so");
    assert!(!message.security.secure);
    assert!(!message.security.quic);
}

/// As [`exchange`], but with each side's TLS details, and with a failed
/// handshake returned rather than unwrapped.
fn tls_exchange(server_tls: tls::TLSConfig, client_tls: tls::TLSConfig, version: Version, port: Port) -> Result<Message, soyokaze::versions::common::Error> {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_pem.into_bytes()], issued.key_pem.into_bytes());
    let roots = vec![issued.certificate_der];

    let server = Server::new(ServerConfig {
        versions: vec![version],
        identity: Some(identity),
        tls: server_tls,
        ..ServerConfig::default()
    });

    let cluster = server.run(Echo, std::slice::from_ref(&port), 1).expect("the port did not open");
    let address = cluster.address().expect("the cluster has no address");

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    let response = runtime.block_on(async move {
        let client = Client::new(ClientConfig { versions: vec![version], roots: Some(roots), tls: client_tls, ..ClientConfig::default() });

        let target = match port {
            Port::QUIC(_) => Port::QUIC(address.port()),
            _ => Port::TCP(address.port()),
        };

        let mut connection = client.connect("localhost", target).await?;
        let request = Message::request(Method::GET, "/index.html", version);

        let response = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request))
            .await
            .expect("the server did not answer")?;

        connection.close().await;
        Ok(response)
    });

    cluster.close(Some(1.0));
    response
}

/// RFC 8446 §4.2.7: the named group codes the handshake carries; secp256r1
/// is 0x0017 and secp384r1 is 0x0018.
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;

#[test]
fn a_server_restricted_to_one_group_settles_the_handshake_on_it() {
    let server_tls = tls::TLSConfig { groups: Some("P-384".into()), ..tls::TLSConfig::default() };

    let response = tls_exchange(server_tls, tls::TLSConfig::default(), Version::V2_0, Port::TCP(0))
        .expect("a group the client also supports must not fail the handshake");

    assert_eq!(
        response.security.tls_group.map(|group| group.0),
        Some(SECP384R1),
        "the group the server was restricted to is the only one the handshake can settle on",
    );
}

#[test]
fn a_client_preferring_one_group_settles_the_handshake_on_it() {
    let client_tls = tls::TLSConfig { groups: Some("P-256".into()), ..tls::TLSConfig::default() };

    let response = tls_exchange(tls::TLSConfig::default(), client_tls, Version::V2_0, Port::TCP(0))
        .expect("a group the server also supports must not fail the handshake");

    assert_eq!(response.security.tls_group.map(|group| group.0), Some(SECP256R1));
}

#[test]
fn a_restricted_group_reaches_a_quic_handshake_too() {
    let p384 = tls::TLSConfig { groups: Some("P-384".into()), ..tls::TLSConfig::default() };
    let x25519 = tls::TLSConfig { groups: Some("X25519".into()), ..tls::TLSConfig::default() };

    let same = tls_exchange(p384.clone(), p384.clone(), Version::V3_0, Port::QUIC(0));
    assert!(same.is_ok(), "one shared group must be enough to complete the handshake");

    let disjoint = tls_exchange(p384, x25519, Version::V3_0, Port::QUIC(0));
    assert!(disjoint.is_err(), "ends with no group in common must fail the handshake rather than pick one unoffered");
}

#[test]
fn a_signature_algorithm_matching_the_key_completes_the_handshake() {
    let server_tls = tls::TLSConfig { signature_algorithms: Some("ecdsa_secp256r1_sha256".into()), ..tls::TLSConfig::default() };

    let response = tls_exchange(server_tls, tls::TLSConfig::default(), Version::V2_0, Port::TCP(0))
        .expect("the algorithm the key signs with must not fail the handshake");

    assert_eq!(response.status_code, Some(200));
}

#[test]
fn a_signature_algorithm_the_key_cannot_sign_with_is_refused_when_the_server_starts() {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_pem.into_bytes()], issued.key_pem.into_bytes());
    let tls = tls::TLSConfig { signature_algorithms: Some("rsa_pss_rsae_sha256".into()), ..tls::TLSConfig::default() };

    let server = Server::new(ServerConfig { versions: vec![Version::V2_0], identity: Some(identity), tls, ..ServerConfig::default() });

    assert!(server.run(Echo, &[Port::TCP(0)], 1).is_err(), "an ECDSA key cannot sign RSA-PSS, so the server must not start");
}

#[test]
fn a_compressed_certificate_serves_tls() {
    let compressed = tls::TLSConfig { certificate_compression: true, ..tls::TLSConfig::default() };

    let response = tls_exchange(compressed.clone(), compressed, Version::V2_0, Port::TCP(0))
        .expect("RFC 8879 compression must not fail a handshake both sides support");

    assert_eq!(response.status_code, Some(200));
}

#[test]
fn a_compressing_server_sends_a_certificate_the_client_must_inflate() {
    use boring::ssl::{CertificateCompressionAlgorithm, CertificateCompressor, SslConnector, SslMethod, SslVerifyMode};

    static INFLATED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    struct CountingZlib;

    impl CertificateCompressor for CountingZlib {
        const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZLIB;
        const CAN_COMPRESS: bool = false;
        const CAN_DECOMPRESS: bool = true;

        fn decompress<W: std::io::Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
            INFLATED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tls::ZlibCertificateCompressor.decompress(input, output)
        }
    }

    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_pem.into_bytes()], issued.key_pem.into_bytes());

    let server = Server::new(ServerConfig {
        versions: vec![Version::V1_1],
        identity: Some(identity),
        tls: tls::TLSConfig { certificate_compression: true, ..tls::TLSConfig::default() },
        ..ServerConfig::default()
    });

    let cluster = server.run(Echo, &[Port::TCP(0)], 1).expect("the port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    runtime.block_on(async move {
        let mut builder = SslConnector::builder(SslMethod::tls()).expect("no connector");
        builder.add_certificate_compression_algorithm(CountingZlib).expect("the algorithm was refused");
        builder.set_verify(SslVerifyMode::NONE);

        let transport = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("the port refused a connection");
        let config = builder.build().configure().expect("no configuration");

        tokio_boring::connect(config, "localhost", transport).await.expect("a compressed certificate must still complete the handshake");
    });

    cluster.close(Some(1.0));

    assert!(
        INFLATED.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "RFC 8879 §4: a server holding a compress-capable algorithm the client advertised must send CompressedCertificate",
    );
}

#[test]
fn a_compressing_server_still_serves_a_client_that_does_not_join_in() {
    let server_tls = tls::TLSConfig { certificate_compression: true, ..tls::TLSConfig::default() };

    let response = tls_exchange(server_tls, tls::TLSConfig::default(), Version::V2_0, Port::TCP(0))
        .expect("a client without the extension must be served plain certificates");

    assert_eq!(response.status_code, Some(200));
}

#[test]
fn tickets_off_and_server_preference_still_complete_a_handshake() {
    let server_tls = tls::TLSConfig { session_tickets: false, prefer_server_ciphers: true, ..tls::TLSConfig::default() };

    let response = tls_exchange(server_tls, tls::TLSConfig::default(), Version::V2_0, Port::TCP(0))
        .expect("declining tickets changes resumption, not the handshake");

    assert_eq!(response.status_code, Some(200));
}

#[test]
fn zlib_certificate_compression_round_trips() {
    use boring::ssl::CertificateCompressor;

    let input: Vec<u8> = (0..4096u32).flat_map(|n| n.to_be_bytes()).collect();

    let mut compressed = Vec::new();
    tls::ZlibCertificateCompressor.compress(&input, &mut compressed).expect("compression failed");

    assert_eq!(compressed.first().map(|byte| byte & 0x0f), Some(8), "the output must be zlib, not raw deflate or gzip");

    let mut decompressed = Vec::new();
    tls::ZlibCertificateCompressor.decompress(&compressed, &mut decompressed).expect("decompression failed");

    assert_eq!(decompressed, input, "what was compressed must come back exactly");
}

#[test]
fn an_unusable_tls_list_is_refused_when_the_context_is_built() {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_pem.into_bytes()], issued.key_pem.into_bytes());
    let versions = [Version::V2_0];

    let bad_ciphers = tls::TLSConfig { ciphers: Some("NO-SUCH-CIPHER".into()), ..tls::TLSConfig::default() };
    let bad_groups = tls::TLSConfig { groups: Some("NoSuchGroup".into()), ..tls::TLSConfig::default() };
    let bad_algorithms = tls::TLSConfig { signature_algorithms: Some("no_such_algorithm".into()), ..tls::TLSConfig::default() };

    for unusable in [&bad_ciphers, &bad_groups, &bad_algorithms] {
        assert!(
            unusable.server(&identity, &versions, None, None, None).is_err(),
            "a list naming nothing usable must surface when the context is built, not at some later handshake",
        );
        assert!(unusable.client(&[], &versions, None).is_err());
    }
}

#[test]
fn a_cipher_list_the_profile_recognises_is_accepted() {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_pem.into_bytes()], issued.key_pem.into_bytes());

    let tls = tls::TLSConfig {
        ciphers: Some("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305".into()),
        ..tls::TLSConfig::default()
    };

    assert!(tls.server(&identity, &[Version::V2_0], None, None, None).is_ok());
    assert!(tls.client(&[], &[Version::V2_0], None).is_ok());
}

#[test]
fn a_pkcs12_identity_serves_tls() {
    let archive = base64::decode(BUNDLE_PKCS12).expect("the archive is not Base64");
    let identity = Identity::from_pkcs12(&archive, "secret").expect("the archive did not open");

    let server = Server::new(ServerConfig { versions: vec![Version::V1_1], identity: Some(identity), ..ServerConfig::default() });
    let cluster = server.run(Echo, &[Port::TCP(0)], 1).expect("the port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    let response = runtime.block_on(async move {
        let client = Client::new(ClientConfig {
            versions: vec![Version::V1_1],
            roots: Some(vec![LEAF.as_bytes().to_vec()]),
            ..ClientConfig::default()
        });

        let transport = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("the port refused a connection");
        let id = ConnectionID(Bytes::from_static(b"test"));

        let mut connection = client
            .connect_stream("soyokaze.test", Box::new(transport), id, "soyokaze.test")
            .await
            .expect("the archived identity did not complete a handshake");

        let request = Message::request(Method::GET, "/index.html", Version::V1_1);
        let response = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request))
            .await
            .expect("the server did not answer")
            .expect("the exchange failed");

        connection.close().await;
        response
    });

    cluster.close(Some(1.0));

    assert_eq!(response.status_code, Some(200));
    assert_eq!(response.body.as_ref().and_then(Body::inline), Some(Bytes::from_static(b"Hello, World!")));
}

#[test]
fn a_client_builds_its_tls_configuration_once() {
    let client = Client::new(ClientConfig::default());

    let first = client.connector().expect("the connector did not build") as *const _;
    let second = client.connector().expect("the connector did not build") as *const _;

    assert!(std::ptr::eq(first, second), "each dial built a fresh TLS configuration instead of reusing the client's");
}

// ---------------------------------------------------------------- conformance

#[test]
fn an_ech_config_refuses_a_name_longer_than_its_length_prefix() {
    let key = [0u8; 32];

    let fits = "a".repeat(tls::ECHKeys::MAXIMUM_PUBLIC_NAME);
    assert!(tls::ECHKeys::encode(&fits, 0, &key).is_ok(), "a name that fits its one-octet length is encodable");

    let over = "a".repeat(tls::ECHKeys::MAXIMUM_PUBLIC_NAME + 1);
    assert!(
        matches!(tls::ECHKeys::encode(&over, 0, &key), Err(soyokaze::Error::TLS(_))),
        "a name that does not fit must be refused, not cut — a client that fails ECH falls back to whatever it names"
    );
    assert!(matches!(tls::ECHKeys::generate(&over, 0), Err(soyokaze::Error::TLS(_))), "and generating one must fail the same way");
}

#[test]
fn an_ech_config_names_the_key_it_was_built_around() {
    let key = [7u8; 32];
    let config = tls::ECHKeys::encode("public.test", 9, &key).expect("an ordinary config did not encode");

    let list = {
        let mut list = (config.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&config);
        list
    };

    let parsed = tls::ECHConfigList::parse(&list).expect("the config list did not parse");
    assert_eq!(parsed.configs.len(), 1);
    assert_eq!(parsed.configs[0].public_name, "public.test");
    assert_eq!(parsed.configs[0].maximum_name_length, tls::ECHKeys::MAXIMUM_NAME_LENGTH);
}

/// An ECHConfig is published inside an ECHConfigList whose own length is two
/// octets, so a config too long for it must be refused, not truncated into a
/// list that every client misreads.
#[test]
fn an_ech_config_refuses_a_key_too_long_for_the_list_length() {
    let huge = vec![0u8; u16::MAX as usize - 16];
    assert!(matches!(tls::ECHKeys::encode("public.test", 0, &huge), Err(soyokaze::Error::TLS(_))));

    let over = vec![0u8; u16::MAX as usize + 1];
    assert!(matches!(tls::ECHKeys::encode("public.test", 0, &over), Err(soyokaze::Error::TLS(_))));
}

/// A TLS server on a kernel-chosen port, serving [`Echo`] over HTTP/1.1 and
/// HTTP/2, with the certificate it presents.
fn tls_server() -> (soyokaze::Cluster, u16, Issued) {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_pem.clone().into_bytes()], issued.key_pem.clone().into_bytes());

    let server = Server::new(ServerConfig { versions: vec![Version::V2_0, Version::V1_1], identity: Some(identity), ..ServerConfig::default() });
    let cluster = server.run(Echo, &[Port::TCP(0)], 1).expect("the port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    (cluster, port, issued)
}

/// Runs a handshake against `port` with a bare BoringSSL client set up by
/// `configure`, and reports the ALPN it settled on.
fn raw_handshake(port: u16, roots: &[u8], configure: impl FnOnce(&mut boring::ssl::SslConnectorBuilder)) -> Result<Option<Vec<u8>>, String> {
    let mut builder = boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).expect("no connector");
    let mut store = boring::x509::store::X509StoreBuilder::new().expect("no store");
    store.add_cert(boring::x509::X509::from_der(roots).expect("not a certificate")).expect("the root was refused");
    builder.set_verify_cert_store(store.build()).expect("the store was refused");
    configure(&mut builder);
    let connector = builder.build();

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async move {
        let transport = tokio::net::TcpStream::connect(("localhost", port)).await.map_err(|error| error.to_string())?;
        let config = connector.configure().map_err(|error| error.to_string())?;
        let stream = tokio_boring::connect(config, "localhost", transport).await.map_err(|error| error.to_string())?;
        Ok(stream.ssl().selected_alpn_protocol().map(<[u8]>::to_vec))
    })
}

/// RFC 7301 §3.2: a server that supports none of the protocols a client
/// offers MUST answer with a fatal `no_application_protocol` alert. Finishing
/// the handshake without a protocol and serving HTTP anyway is what
/// cross-protocol attacks such as ALPACA rely on.
#[test]
fn a_client_offering_no_protocol_the_server_speaks_is_refused() {
    let (cluster, port, issued) = tls_server();

    let result = raw_handshake(port, &issued.certificate_der, |builder| {
        builder.set_alpn_protos(b"\x03ftp").expect("the ALPN list was refused");
    });

    let error = result.expect_err("a handshake that agreed on no protocol must fail");
    assert!(error.to_lowercase().contains("no_application_protocol") || error.to_lowercase().contains("no application protocol"), "the failure must be the no_application_protocol alert: {error}");

    cluster.close(Some(1.0));
}

/// RFC 7301 §3.1: ALPN is optional, so a client that sends no extension at
/// all is still served — with the HTTP/1.1 it is presumed to speak.
#[test]
fn a_client_offering_no_alpn_at_all_is_still_served() {
    let (cluster, port, issued) = tls_server();

    let alpn = raw_handshake(port, &issued.certificate_der, |_| {}).expect("a client without ALPN must complete the handshake");
    assert_eq!(alpn, None, "no protocol is selected for a client that offered none");

    cluster.close(Some(1.0));
}

/// A client offering a protocol the server speaks among others it does not
/// is served with the one in common.
#[test]
fn a_client_offering_one_protocol_in_common_is_served_with_it() {
    let (cluster, port, issued) = tls_server();

    let alpn = raw_handshake(port, &issued.certificate_der, |builder| {
        builder.set_alpn_protos(b"\x03ftp\x02h2").expect("the ALPN list was refused");
    });

    assert_eq!(alpn.expect("the handshake must complete").as_deref(), Some(&b"h2"[..]));

    cluster.close(Some(1.0));
}

/// RFC 8996: TLS 1.0 and 1.1 MUST NOT be negotiated, so a server refuses a
/// client that offers nothing newer.
#[test]
fn a_server_refuses_tls_older_than_1_2() {
    let (cluster, port, issued) = tls_server();

    for old in [boring::ssl::SslVersion::TLS1, boring::ssl::SslVersion::TLS1_1] {
        let result = raw_handshake(port, &issued.certificate_der, |builder| {
            builder.set_min_proto_version(Some(old)).expect("the minimum was refused");
            builder.set_max_proto_version(Some(old)).expect("the maximum was refused");
        });
        assert!(result.is_err(), "a handshake at {old:?} must be refused");
    }

    let modern = raw_handshake(port, &issued.certificate_der, |builder| {
        builder.set_max_proto_version(Some(boring::ssl::SslVersion::TLS1_2)).expect("the maximum was refused");
    });
    assert!(modern.is_ok(), "TLS 1.2 must still be served: {modern:?}");

    cluster.close(Some(1.0));
}

/// RFC 8996 binds the client too: a server that offers nothing newer than
/// TLS 1.1 is refused.
#[test]
fn a_client_refuses_tls_older_than_1_2() {
    let issued = issue("localhost");

    let mut builder = boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls()).expect("no acceptor");
    builder.set_certificate(&boring::x509::X509::from_der(&issued.certificate_der).expect("not a certificate")).expect("the certificate was refused");
    builder.set_private_key(&boring::pkey::PKey::private_key_from_der(&issued.key_der).expect("not a key")).expect("the key was refused");
    builder.set_min_proto_version(Some(boring::ssl::SslVersion::TLS1)).expect("the minimum was refused");
    builder.set_max_proto_version(Some(boring::ssl::SslVersion::TLS1_1)).expect("the maximum was refused");
    builder.set_cipher_list("ALL").expect("the cipher list was refused");
    let acceptor = std::sync::Arc::new(builder.build());

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
        let port = listener.local_addr().expect("no address").port();

        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = tokio_boring::accept(&acceptor, stream).await;
            }
        });

        let client = Client::new(ClientConfig { versions: vec![Version::V1_1], roots: Some(vec![issued.certificate_der.clone()]), ..ClientConfig::default() });
        let result = client.connect("127.0.0.1", Port::TCP(port)).await;

        assert!(matches!(result, Err(soyokaze::Error::TLS(_))), "a server limited to TLS 1.1 must be refused");
    });
}

/// The floor every context is built with is TLS 1.2, as RFC 8996 sets it.
#[test]
fn the_minimum_tls_version_is_1_2() {
    assert_eq!(tls::TLSConfig::MINIMUM_VERSION, tls::TLSVersion::V1_2);
    assert_eq!(tls::TLSVersion::V1_2, tls::TLSVersion(0x0303), "RFC 5246 §A.1 gives TLS 1.2 the code 3,3");
}

/// Whether a session from a handshake with `first` resumes on `second`.
///
/// Each acceptor serves one connection on a listener of its own; the client
/// reads one octet from the first, which is when a TLS 1.3 ticket arrives,
/// and offers the session it got to the second.
fn resumes(first: boring::ssl::SslAcceptor, second: boring::ssl::SslAcceptor, version: boring::ssl::SslVersion, roots: &[u8]) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut builder = boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).expect("no connector");
    let mut store = boring::x509::store::X509StoreBuilder::new().expect("no store");
    store.add_cert(boring::x509::X509::from_der(roots).expect("not a certificate")).expect("the root was refused");
    builder.set_verify_cert_store(store.build()).expect("the store was refused");
    builder.set_min_proto_version(Some(version)).expect("the minimum was refused");
    builder.set_max_proto_version(Some(version)).expect("the maximum was refused");

    // A TLS 1.3 client learns resumable sessions only from the tickets that
    // follow the handshake, which BoringSSL hands to this callback.
    let issued: std::sync::Arc<std::sync::Mutex<Option<boring::ssl::SslSession>>> = std::sync::Arc::default();
    let keep = issued.clone();
    builder.set_session_cache_mode(boring::ssl::SslSessionCacheMode::CLIENT);
    builder.set_new_session_callback(move |_, session| {
        *keep.lock().expect("poisoned") = Some(session);
    });
    let connector = builder.build();

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
    runtime.block_on(async move {
        let mut ports = Vec::new();
        for acceptor in [first, second] {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
            ports.push(listener.local_addr().expect("no address").port());
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("no connection");
                let mut stream = tokio_boring::accept(&acceptor, stream).await.expect("the handshake failed");
                stream.write_all(b"x").await.expect("the octet did not go out");
                let mut rest = [0u8; 1];
                let _ = stream.read(&mut rest).await;
            });
        }

        let transport = tokio::net::TcpStream::connect(("127.0.0.1", ports[0])).await.expect("no connection");
        let config = connector.configure().expect("no configuration");
        let mut stream = tokio_boring::connect(config, "localhost", transport).await.expect("the first handshake failed");
        let mut octet = [0u8; 1];
        stream.read_exact(&mut octet).await.expect("the octet did not arrive");
        let session = issued.lock().expect("poisoned").take().expect("no session was issued");
        drop(stream);

        let transport = tokio::net::TcpStream::connect(("127.0.0.1", ports[1])).await.expect("no connection");
        let mut config = connector.configure().expect("no configuration");
        unsafe { config.set_session(&session) }.expect("the session was refused");
        let stream = tokio_boring::connect(config, "localhost", transport).await.expect("the second handshake failed");
        stream.ssl().session_reused()
    })
}

/// Two contexts sharing [`tls::TicketKeys`] open each other's tickets — which
/// is what lets a client resume on whichever worker `SO_REUSEPORT` sends it
/// to — over TLS 1.3 and TLS 1.2 alike (RFC 8446 §2.2, RFC 5077).
#[test]
fn contexts_sharing_ticket_keys_resume_each_others_sessions() {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_der.clone()], issued.key_der.clone());
    let config = tls::TLSConfig::default();
    let keys = tls::TicketKeys::new(0.0);

    for version in [boring::ssl::SslVersion::TLS1_3, boring::ssl::SslVersion::TLS1_2] {
        let first = config.server(&identity, &[Version::V1_1], None, Some(&keys), None).expect("no context");
        let second = config.server(&identity, &[Version::V1_1], None, Some(&keys), None).expect("no context");
        assert!(resumes(first, second, version, &issued.certificate_der), "a ticket from one context must resume on another sharing its keys ({version:?})");
    }
}

/// The converse, which is the defect shared keys fix: two contexts with keys
/// of their own cannot open each other's tickets.
#[test]
fn contexts_with_keys_of_their_own_do_not_resume_each_others_sessions() {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_der.clone()], issued.key_der.clone());
    let config = tls::TLSConfig::default();

    let first = config.server(&identity, &[Version::V1_1], None, Some(&tls::TicketKeys::new(0.0)), None).expect("no context");
    let second = config.server(&identity, &[Version::V1_1], None, Some(&tls::TicketKeys::new(0.0)), None).expect("no context");
    assert!(!resumes(first, second, boring::ssl::SslVersion::TLS1_3, &issued.certificate_der), "keys that differ must not open each other's tickets");
}

/// A key seals new tickets for one rotation period and opens them for one
/// more, then is gone — BoringSSL's scheme for its own keys.
#[test]
fn ticket_keys_rotate_and_expire() {
    let rotation = std::time::Duration::from_secs(10);
    let start = std::time::Instant::now();
    let mut keyring = tls::TicketKeyring::default();

    keyring.rotate(start, rotation);
    let first = keyring.current.as_ref().expect("no key was made").name;
    assert!(keyring.previous.is_none());

    keyring.rotate(start + std::time::Duration::from_secs(9), rotation);
    assert_eq!(keyring.current.as_ref().expect("no key").name, first, "a key is kept for its whole period");

    keyring.rotate(start + rotation, rotation);
    let second = keyring.current.as_ref().expect("no key").name;
    assert_ne!(second, first, "a key is replaced once its period is over");
    assert_eq!(keyring.previous.as_ref().expect("the old key must still open tickets").name, first);

    keyring.rotate(start + rotation * 2, rotation);
    assert!(keyring.previous.as_ref().is_none_or(|key| key.name != first), "a key is gone after two periods");
}

/// Zero, negative and non-finite periods take the default, rather than a key
/// that is never rotated or one replaced on every handshake.
#[test]
fn an_unusable_ticket_rotation_takes_the_default() {
    let default = std::time::Duration::from_secs_f64(tls::TicketKeys::ROTATION);
    assert_eq!(tls::TicketKeys::ROTATION, 48.0 * 60.0 * 60.0, "BoringSSL rotates its own keys every 48 hours");

    for period in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        assert_eq!(tls::TicketKeys::new(period).rotation(), default, "{period}");
    }
    assert_eq!(tls::TicketKeys::new(60.0).rotation(), std::time::Duration::from_secs(60));
}

/// Raising the minimum to TLS 1.3 refuses a client that can only offer
/// TLS 1.2, and still serves one that offers TLS 1.3.
#[test]
fn a_minimum_of_tls_1_3_refuses_tls_1_2() {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_der.clone()], issued.key_der.clone());
    let config = tls::TLSConfig { minimum_version: tls::TLSVersion::V1_3, ..tls::TLSConfig::default() };

    let server = Server::new(ServerConfig { versions: vec![Version::V1_1], identity: Some(identity), tls: config, ..ServerConfig::default() });
    let cluster = server.run(Echo, &[Port::TCP(0)], 1).expect("the port did not open");
    let port = cluster.address().expect("no address").port();

    let old = raw_handshake(port, &issued.certificate_der, |builder| {
        builder.set_max_proto_version(Some(boring::ssl::SslVersion::TLS1_2)).expect("the maximum was refused");
    });
    assert!(old.is_err(), "TLS 1.2 must be refused under a TLS 1.3 minimum");

    let new = raw_handshake(port, &issued.certificate_der, |_| {});
    assert!(new.is_ok(), "TLS 1.3 must still be served: {new:?}");

    cluster.close(Some(1.0));
}

/// RFC 8996: a minimum below TLS 1.2 is never honoured, and a code that names
/// no known version is refused rather than taken for some other floor.
#[test]
fn a_minimum_below_tls_1_2_or_unknown_is_refused() {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_der.clone()], issued.key_der.clone());

    for code in [0x0300, 0x0301, 0x0302, 0x0305, 0x7f1c] {
        let config = tls::TLSConfig { minimum_version: tls::TLSVersion(code), ..tls::TLSConfig::default() };
        assert!(config.server(&identity, &[Version::V1_1], None, None, None).is_err(), "0x{code:04x} must be refused");
        assert!(config.client(&[], &[Version::V1_1], None).is_err(), "0x{code:04x} must be refused");
    }

    assert_eq!(tls::TLSConfig::default().minimum_version, tls::TLSVersion::V1_2);
}

/// A trust store is built once and shared by every QUIC context built from
/// it; each context still verifies against it.
#[test]
fn one_trust_store_serves_many_quic_contexts() {
    let issued = issue("localhost");
    let store = tls::TLSConfig::trust_store(std::slice::from_ref(&issued.certificate_der)).expect("the store did not build");
    let config = tls::TLSConfig::default();

    for _ in 0..3 {
        assert!(config.quic_client(&store, None).is_ok());
    }

    assert!(tls::TLSConfig::trust_store(&[b"not a certificate".to_vec()]).is_err());
}

/// Neither an identity's private key nor an ECH private key may appear in
/// their `Debug` form, which is what ends up in logs.
#[test]
fn debug_output_leaves_private_keys_out() {
    let key = vec![0xA5; 48];
    let identity = Identity::new(vec![vec![1, 2, 3]], key.clone());
    let printed = format!("{identity:?}");
    assert!(!printed.contains(&format!("{key:?}")), "the identity key was printed: {printed}");
    assert!(!printed.contains("165"), "the identity key was printed: {printed}");

    let keys = tls::ECHKeys::generate("public.example", 1).expect("ECH keys must generate");
    let printed = format!("{keys:?}");
    assert!(!printed.contains(&format!("{:?}", keys.private_key)), "the ECH private key was printed: {printed}");
}

/// An ECHConfigList's length is two octets (draft-ietf-tls-esni §4), so a
/// config too long for it must be refused rather than published with a
/// truncated length.
#[test]
fn a_config_too_long_for_a_list_is_refused() {
    let keys = tls::ECHKeys { config: vec![0; usize::from(u16::MAX) + 1], private_key: vec![0; 32] };
    assert!(matches!(keys.config_list(), Err(soyokaze::Error::Invalid(_))));

    let fits = tls::ECHKeys::generate("public.example", 1).expect("ECH keys must generate");
    let list = fits.config_list().expect("a generated config fits a list");
    assert_eq!(usize::from(u16::from_be_bytes([list[0], list[1]])), fits.config.len());
}

/// RFC 8446 §B.4 and RFC 8442 §6: the cipher suite codes the default list
/// names. `TLS_AES_*` are TLS 1.3 suites; the `ECDHE_ECDSA` ones are TLS 1.2.
const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const ECDHE_ECDSA_AES128_GCM_SHA256: u16 = 0xc02b;
const ECDHE_ECDSA_AES256_GCM_SHA384: u16 = 0xc02c;

/// draft-ietf-tls-ecdhe-mlkem and draft-ietf-tls-mlkem: the IANA codes of
/// X25519MLKEM768 and MLKEM1024.
const X25519MLKEM768: u16 = 0x11ec;
const MLKEM1024: u16 = 0x0202;

/// RFC 5246 §A.1: TLS 1.2 is 0x0303.
const TLS_1_2: u16 = 0x0303;

/// Runs a soyokaze server with `server_tls` and dials it with a bare
/// BoringSSL client that `configure` shapes, so a test can offer exactly what
/// it means to offer. Returns what the handshake settled, or `None` when it
/// failed.
fn offer_to(server_tls: tls::TLSConfig, configure: impl FnOnce(&mut boring::ssl::SslConnectorBuilder)) -> Option<Security> {
    use boring::ssl::{SslConnector, SslMethod, SslVerifyMode};

    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_pem.into_bytes()], issued.key_pem.into_bytes());

    let server = Server::new(ServerConfig { versions: vec![Version::V1_1], identity: Some(identity), tls: server_tls, ..ServerConfig::default() });
    let cluster = server.run(Echo, &[Port::TCP(0)], 1).expect("the port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    let settled = runtime.block_on(async move {
        let mut builder = SslConnector::builder(SslMethod::tls()).expect("no connector");
        builder.set_verify(SslVerifyMode::NONE);
        configure(&mut builder);

        let transport = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("the port refused a connection");
        let config = builder.build().configure().expect("no configuration");

        let stream = tokio::time::timeout(std::time::Duration::from_secs(10), tokio_boring::connect(config, "localhost", transport))
            .await
            .expect("the handshake hung");

        stream.ok().map(|stream| Security::of(stream.ssl()))
    });

    cluster.close(Some(1.0));
    settled
}

/// Sets the TLS 1.3 suites a bare client offers, in its order of preference.
fn offer_tls13(builder: &mut boring::ssl::SslConnectorBuilder, ciphers: &[u16]) {

    let set = unsafe { boring_sys::SSL_CTX_set1_tls13_ciphers(builder.as_ptr(), ciphers.as_ptr(), std::ptr::null(), ciphers.len()) };
    assert_eq!(set, 1, "BoringSSL refused the test's TLS 1.3 suites");
}

/// Limits a bare client to TLS 1.2 and to `ciphers`.
fn offer_tls12(builder: &mut boring::ssl::SslConnectorBuilder, ciphers: &str) {
    builder.set_max_proto_version(Some(boring::ssl::SslVersion::TLS1_2)).expect("TLS 1.2 was refused");
    builder.set_strict_cipher_list(ciphers).expect("the test's cipher list was refused");
}

#[test]
fn the_defaults_settle_on_the_most_preferred_suite_and_group() {
    let response = tls_exchange(tls::TLSConfig::default(), tls::TLSConfig::default(), Version::V2_0, Port::TCP(0))
        .expect("two default ends must complete a handshake");

    assert_eq!(response.security.tls_version.map(|version| version.0), Some(TLS_1_3));
    assert_eq!(response.security.tls_cipher.map(|cipher| cipher.0), Some(TLS_AES_256_GCM_SHA384), "AES-256-GCM is listed first");
    assert_eq!(response.security.tls_group.map(|group| group.0), Some(X25519MLKEM768), "X25519MLKEM768 is listed first");
}

#[test]
fn a_default_server_admits_only_the_listed_tls13_suites() {
    for (cipher, admitted) in [(TLS_AES_256_GCM_SHA384, true), (TLS_AES_128_GCM_SHA256, true), (TLS_CHACHA20_POLY1305_SHA256, false)] {
        let settled = offer_to(tls::TLSConfig::default(), |builder| offer_tls13(builder, &[cipher]));

        assert_eq!(settled.is_some(), admitted, "0x{cipher:04x} must be admitted only if the default list names it");

        if let Some(security) = settled {
            assert_eq!(security.tls_cipher.map(|settled| settled.0), Some(cipher));
        }
    }
}

#[test]
fn a_default_server_admits_only_the_listed_tls12_suite() {
    let settled = offer_to(tls::TLSConfig::default(), |builder| offer_tls12(builder, "ECDHE-ECDSA-AES256-GCM-SHA384"))
        .expect("the one TLS 1.2 suite on the default list must be admitted");

    assert_eq!(settled.tls_version.map(|version| version.0), Some(TLS_1_2));
    assert_eq!(settled.tls_cipher.map(|cipher| cipher.0), Some(ECDHE_ECDSA_AES256_GCM_SHA384));

    for unlisted in ["ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-ECDSA-AES256-SHA", "AES256-GCM-SHA384"] {
        assert!(
            offer_to(tls::TLSConfig::default(), |builder| offer_tls12(builder, unlisted)).is_none(),
            "{unlisted} is not on the default list and must not be negotiated",
        );
    }
}

#[test]
fn a_server_refuses_anything_older_than_tls12() {
    // A CBC suite exists in TLS 1.1 and 1.2 alike, so with it on the server's
    // list only the version can tell the two handshakes apart.
    let cbc = tls::TLSConfig { ciphers: Some("TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-SHA".into()), ..tls::TLSConfig::default() };

    let at_tls12 = offer_to(cbc.clone(), |builder| offer_tls12(builder, "ECDHE-ECDSA-AES128-SHA"));
    assert!(at_tls12.is_some(), "the control: the suite itself must be acceptable at TLS 1.2");

    let at_tls11 = offer_to(cbc, |builder| {
        builder.set_strict_cipher_list("ECDHE-ECDSA-AES128-SHA").expect("the test's cipher list was refused");
        builder.set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_1)).expect("TLS 1.1 was refused");
        builder.set_max_proto_version(Some(boring::ssl::SslVersion::TLS1_1)).expect("TLS 1.1 was refused");
    });
    assert!(at_tls11.is_none(), "RFC 8996: TLS 1.1 MUST NOT be negotiated");
}

#[test]
fn a_default_server_admits_only_the_listed_signature_algorithms() {
    let offering = |algorithms: &'static str| {
        move |builder: &mut boring::ssl::SslConnectorBuilder| {
            offer_tls12(builder, "ECDHE-ECDSA-AES256-GCM-SHA384");
            builder.set_sigalgs_list(algorithms).expect("the test's algorithms were refused");
        }
    };

    assert!(offer_to(tls::TLSConfig::default(), offering("ecdsa_secp256r1_sha256")).is_some(), "the P-256 key signs a listed algorithm");
    assert!(offer_to(tls::TLSConfig::default(), offering("ecdsa_sha1")).is_none(), "ecdsa_sha1 is not on the default list");
}

#[test]
fn a_configured_signature_list_binds_every_certificate() {
    let offering = |algorithms: &'static str| {
        move |builder: &mut boring::ssl::SslConnectorBuilder| {
            offer_tls12(builder, "ECDHE-ECDSA-AES256-GCM-SHA384");
            builder.set_sigalgs_list(algorithms).expect("the test's algorithms were refused");
        }
    };

    // TLS 1.2 lets a P-256 key sign with SHA-384 too, so only the server's
    // list can refuse it.
    for list in ["ecdsa_secp256r1_sha256", "ECDSA+SHA256"] {
        let only = || tls::TLSConfig { signature_algorithms: Some(list.into()), ..tls::TLSConfig::default() };
        assert!(offer_to(only(), offering("ecdsa_secp256r1_sha256")).is_some(), "{list}: the listed algorithm is used");
        assert!(offer_to(only(), offering("ecdsa_secp384r1_sha384")).is_none(), "{list}: an algorithm left off the list must not be signed with");
    }
}

#[test]
fn an_unknown_signature_algorithm_is_refused() {
    let config = tls::TLSConfig { signature_algorithms: Some("ecdsa_secp256r1_sha256:no_such_algorithm".into()), ..tls::TLSConfig::default() };
    assert!(matches!(config.signing_algorithms(), Err(soyokaze::Error::TLS(_))), "a name that means nothing must not be dropped silently");
}

#[test]
fn a_default_server_admits_only_the_listed_groups() {
    for (group, code) in [("X25519MLKEM768", X25519MLKEM768), ("MLKEM1024", MLKEM1024), ("P-384", SECP384R1), ("P-256", SECP256R1)] {
        let settled = offer_to(tls::TLSConfig::default(), |builder| builder.set_curves_list(group).expect("the test's group was refused"));

        assert_eq!(settled.and_then(|security| security.tls_group).map(|group| group.0), Some(code), "{group} is on the default list");
    }

    for unlisted in ["X25519", "P-521"] {
        let settled = offer_to(tls::TLSConfig::default(), |builder| builder.set_curves_list(unlisted).expect("the test's group was refused"));

        assert!(settled.is_none(), "{unlisted} is not on the default list and must not be negotiated");
    }
}

#[test]
fn a_default_server_prefers_its_own_suite_order() {
    let preferring_aes128 = |builder: &mut boring::ssl::SslConnectorBuilder| offer_tls13(builder, &[TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384]);

    let settled = offer_to(tls::TLSConfig::default(), preferring_aes128).expect("both suites are on the default list");
    assert_eq!(settled.tls_cipher.map(|cipher| cipher.0), Some(TLS_AES_256_GCM_SHA384), "TLS 1.3: the server's first choice must win");

    let deferring = tls::TLSConfig { prefer_server_ciphers: false, ..tls::TLSConfig::default() };
    let settled = offer_to(deferring, preferring_aes128).expect("both suites are on the default list");
    assert_eq!(settled.tls_cipher.map(|cipher| cipher.0), Some(TLS_AES_128_GCM_SHA256), "TLS 1.3: with preference off, the client's order wins");

    let both = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384";
    let server_list = Some("TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256".to_owned());

    let preferring = tls::TLSConfig { ciphers: server_list.clone(), ..tls::TLSConfig::default() };
    let settled = offer_to(preferring, |builder| offer_tls12(builder, both)).expect("both suites are on the server's list");
    assert_eq!(settled.tls_cipher.map(|cipher| cipher.0), Some(ECDHE_ECDSA_AES256_GCM_SHA384), "TLS 1.2: the server's first choice must win");

    let deferring = tls::TLSConfig { ciphers: server_list, prefer_server_ciphers: false, ..tls::TLSConfig::default() };
    let settled = offer_to(deferring, |builder| offer_tls12(builder, both)).expect("both suites are on the server's list");
    assert_eq!(settled.tls_cipher.map(|cipher| cipher.0), Some(ECDHE_ECDSA_AES128_GCM_SHA256), "TLS 1.2: with preference off, the client's order wins");
}

/// A self-signed RSA certificate for `localhost` and its key, as PEM.
fn issue_rsa() -> (Vec<u8>, Vec<u8>) {
    use boring::asn1::Asn1Time;
    use boring::hash::MessageDigest;
    use boring::pkey::PKey;
    use boring::rsa::Rsa;
    use boring::x509::extension::SubjectAlternativeName;
    use boring::x509::{X509Builder, X509NameBuilder};

    let key = PKey::from_rsa(Rsa::generate(2048).expect("no RSA key")).expect("no key");

    let mut name = X509NameBuilder::new().expect("no name");
    name.append_entry_by_text("CN", "localhost").expect("no common name");
    let name = name.build();

    let mut builder = X509Builder::new().expect("no certificate");
    builder.set_version(2).expect("no version");
    builder.set_subject_name(&name).expect("no subject");
    builder.set_issuer_name(&name).expect("no issuer");
    builder.set_pubkey(&key).expect("no public key");
    builder.set_not_before(&Asn1Time::days_from_now(0).expect("no time")).expect("no start");
    builder.set_not_after(&Asn1Time::days_from_now(1).expect("no time")).expect("no end");
    let san = SubjectAlternativeName::new().dns("localhost").build(&builder.x509v3_context(None, None)).expect("no SAN");
    builder.append_extension(&san).expect("the SAN was refused");
    builder.sign(&key, MessageDigest::sha256()).expect("the certificate was not signed");

    (builder.build().to_pem().expect("no PEM"), key.private_key_to_pem_pkcs8().expect("no key PEM"))
}

#[test]
fn a_default_client_refuses_an_rsa_server_until_told_otherwise() {
    let (certificate, key) = issue_rsa();
    let rsa = tls::TLSConfig {
        ciphers: Some("TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES256-GCM-SHA384".into()),
        signature_algorithms: Some("rsa_pss_rsae_sha256".into()),
        ..tls::TLSConfig::default()
    };

    let server = Server::new(ServerConfig {
        versions: vec![Version::V1_1],
        identity: Some(Identity::new(vec![certificate.clone()], key)),
        tls: rsa.clone(),
        ..ServerConfig::default()
    });

    let cluster = server.run(Echo, &[Port::TCP(0)], 1).expect("the port did not open");
    let port = cluster.address().expect("the cluster has no address").port();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

    let (default, widened) = runtime.block_on(async move {
        let dial = |tls: tls::TLSConfig| {
            let client = Client::new(ClientConfig { versions: vec![Version::V1_1], roots: Some(vec![certificate.clone()]), tls, ..ClientConfig::default() });
            async move { client.connect("localhost", Port::TCP(port)).await.map(|connection| connection.security()) }
        };

        (dial(tls::TLSConfig::default()).await, dial(rsa).await)
    });

    cluster.close(Some(1.0));

    assert!(default.is_err(), "the default list accepts ECDSA signatures only");
    assert!(widened.is_ok(), "a client that lists an RSA signature algorithm must reach an RSA server");
}

#[test]
fn the_default_groups_keep_the_listed_order() {
    let groups: Vec<&str> = tls::TLSConfig::default_groups().split(':').collect();
    let position = |name: &str| groups.iter().position(|group| *group == name).unwrap_or_else(|| panic!("{name} must be on the default list"));

    // Every BoringSSL this crate builds with implements these four; the
    // others on the requested list join between them once it does.
    assert!(position("X25519MLKEM768") < position("MLKEM1024"));
    assert!(position("MLKEM1024") < position("P-384"));
    assert!(position("P-384") < position("P-256"));
    assert_eq!(groups.first(), Some(&"X25519MLKEM768"), "the most preferred group comes first");

    for unlisted in ["X25519", "P-521", "X25519Kyber768Draft00", "P256Kyber768Draft00"] {
        assert!(!groups.contains(&unlisted), "{unlisted} is not on the requested list");
    }
}

#[test]
fn a_default_client_offers_only_the_listed_suites_and_groups() {
    let tls13_only = |ciphers: &str| tls::TLSConfig { ciphers: Some(ciphers.into()), minimum_version: tls::TLSVersion::V1_3, ..tls::TLSConfig::default() };

    let chacha = tls_exchange(tls13_only("TLS_CHACHA20_POLY1305_SHA256"), tls::TLSConfig::default(), Version::V2_0, Port::TCP(0));
    assert!(chacha.is_err(), "a default client must not accept ChaCha20-Poly1305");

    let aes128 = tls_exchange(tls13_only("TLS_AES_128_GCM_SHA256"), tls::TLSConfig::default(), Version::V2_0, Port::TCP(0))
        .expect("a default client offers AES-128-GCM");
    assert_eq!(aes128.security.tls_cipher.map(|cipher| cipher.0), Some(TLS_AES_128_GCM_SHA256));

    let x25519 = tls::TLSConfig { groups: Some("X25519".into()), ..tls::TLSConfig::default() };
    assert!(tls_exchange(x25519, tls::TLSConfig::default(), Version::V2_0, Port::TCP(0)).is_err(), "a default client must not settle on X25519 alone");

    let mlkem = tls::TLSConfig { groups: Some("MLKEM1024".into()), ..tls::TLSConfig::default() };
    let settled = tls_exchange(mlkem, tls::TLSConfig::default(), Version::V2_0, Port::TCP(0)).expect("a default client offers MLKEM1024");
    assert_eq!(settled.security.tls_group.map(|group| group.0), Some(MLKEM1024));
}

#[test]
fn the_default_lists_hold_over_quic_too() {
    let quic = |client: tls::TLSConfig| tls_exchange(tls::TLSConfig::default(), client, Version::V3_0, Port::QUIC(0));
    let tls13_only = |ciphers: &str| tls::TLSConfig { ciphers: Some(ciphers.into()), minimum_version: tls::TLSVersion::V1_3, ..tls::TLSConfig::default() };

    assert!(quic(tls::TLSConfig::default()).is_ok(), "two default ends complete an HTTP/3 handshake");
    assert!(quic(tls13_only("TLS_CHACHA20_POLY1305_SHA256")).is_err(), "ChaCha20-Poly1305 is not on the default list");
    assert!(quic(tls::TLSConfig { groups: Some("X25519".into()), ..tls::TLSConfig::default() }).is_err(), "X25519 alone is not on the default list");
    assert!(quic(tls13_only("TLS_AES_128_GCM_SHA256")).is_ok(), "AES-128-GCM is on the default list");
}

#[test]
fn a_cipher_list_without_a_tls12_suite_needs_tls13_as_the_minimum() {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_pem.into_bytes()], issued.key_pem.into_bytes());
    let only_tls13 = Some("TLS_AES_256_GCM_SHA384".to_owned());

    let with_tls12 = tls::TLSConfig { ciphers: only_tls13.clone(), ..tls::TLSConfig::default() };
    assert!(with_tls12.server(&identity, &[Version::V2_0], None, None, None).is_err(), "TLS 1.2 would be left with no suite");

    let without_tls12 = tls::TLSConfig { ciphers: only_tls13, minimum_version: tls::TLSVersion::V1_3, ..tls::TLSConfig::default() };
    assert!(without_tls12.server(&identity, &[Version::V2_0], None, None, None).is_ok());
}

#[test]
fn a_tls13_only_cipher_list_builds_a_quic_context_whatever_the_minimum() {
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_pem.into_bytes()], issued.key_pem.into_bytes());
    let tls = tls::TLSConfig { ciphers: Some("TLS_AES_256_GCM_SHA384".into()), ..tls::TLSConfig::default() };

    assert!(tls.quic_server(&identity, None, None, None).is_ok(), "RFC 9001 §4.2: QUIC never speaks TLS 1.2, so it needs no TLS 1.2 suite");
    assert!(tls.quic_client(&tls::TLSConfig::trust_store(&[]).expect("no store"), None).is_ok());
}

#[test]
fn a_cipher_list_that_names_nothing_is_refused() {
    for empty in ["", ":", " : "] {
        let tls = tls::TLSConfig { ciphers: Some(empty.into()), minimum_version: tls::TLSVersion::V1_3, ..tls::TLSConfig::default() };

        assert!(tls.client(&[], &[Version::V2_0], None).is_err(), "{empty:?} must not fall back on BoringSSL's own suites");
    }
}

#[test]
fn a_rule_on_a_tls13_suite_is_refused_rather_than_ignored() {
    for rule in ["!TLS_CHACHA20_POLY1305_SHA256", "-TLS_CHACHA20_POLY1305_SHA256", "+TLS_AES_128_GCM_SHA256", "[TLS_AES_128_GCM_SHA256|TLS_AES_256_GCM_SHA384]"] {
        let tls = tls::TLSConfig { ciphers: Some(format!("{rule}:ECDHE-ECDSA-AES256-GCM-SHA384")), ..tls::TLSConfig::default() };

        assert!(tls.client(&[], &[Version::V2_0], None).is_err(), "{rule} would have no effect on TLS 1.3 and must be refused");
    }
}

#[test]
fn a_cipher_list_with_one_unknown_entry_is_refused_whole() {
    let tls = tls::TLSConfig { ciphers: Some("ECDHE-ECDSA-AES256-GCM-SHA384:NO-SUCH-CIPHER".into()), ..tls::TLSConfig::default() };

    assert!(tls.client(&[], &[Version::V2_0], None).is_err(), "a typo must not silently narrow the list");
}

#[test]
fn a_server_refuses_an_identity_no_configured_signature_algorithm_can_sign_with() {
    let rsa = boring::pkey::PKey::from_rsa(boring::rsa::Rsa::generate(2048).expect("no RSA key")).expect("no key");
    let issued = issue("localhost");
    let ecdsa = Identity::new(vec![issued.certificate_der.clone()], issued.key_der.clone());

    let default = tls::TLSConfig::default();
    assert!(default.check_key(&rsa).is_err(), "an RSA key cannot sign under the ECDSA-only default");
    assert!(default.check_key(&ecdsa.private_key().unwrap()).is_ok());

    let widened = tls::TLSConfig { signature_algorithms: Some("ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256".into()), ..tls::TLSConfig::default() };
    assert!(widened.check_key(&rsa).is_ok());

    let other_curve = tls::TLSConfig { signature_algorithms: Some("ecdsa_secp384r1_sha384".into()), ..tls::TLSConfig::default() };
    assert!(other_curve.check_key(&ecdsa.private_key().unwrap()).is_err(), "a P-256 key cannot sign with a P-384 algorithm");

    let unknown = tls::TLSConfig { signature_algorithms: Some("a_name_from_the_future".into()), ..tls::TLSConfig::default() };
    assert!(unknown.check_key(&rsa).is_ok(), "an entry this does not know is left to BoringSSL");
}

#[test]
fn building_a_context_for_a_key_nothing_can_sign_with_fails_at_start_up() {
    let rsa = boring::pkey::PKey::from_rsa(boring::rsa::Rsa::generate(2048).expect("no RSA key")).expect("no key");
    let issued = issue("localhost");
    let identity = Identity::new(vec![issued.certificate_der.clone()], rsa.private_key_to_der_pkcs8().unwrap());

    let tls = tls::TLSConfig::default();
    assert!(tls.server(&identity, &[Version::V2_0], None, None, None).is_err());
    assert!(tls.quic_server(&identity, None, None, None).is_err());
}

/// Answers with every `x-opaque` value the request carried, as fields and as
/// the body, so the client can see what the server read.
#[derive(Clone)]
struct Opaque;

impl Handler for Opaque {
    async fn on_request(&self, request: Request) -> Response {
        let values: Vec<&[u8]> = request.headers.get_all_bytes("x-opaque").collect();

        let mut response = Response::new(200).with_body(values.join(&b'\n'));
        for value in values {
            response.headers.append("x-opaque", value);
        }
        response
    }
}

/// RFC 9110 §5.5 lets a field value carry obs-text (%x80-FF) and has a
/// recipient treat it as opaque; RFC 9112 §5, RFC 7541 §5.2 and RFC 9204
/// §4.1.2 each carry any octets. Over HTTP/1.1, HTTP/2 and HTTP/3, a client
/// sends values a server reads and sends back, and both ends see exactly the
/// octets that were set: none replaced, and none that differ made the same.
#[test]
fn an_obs_text_value_crosses_every_version_octet_for_octet() {
    let long: Vec<u8> = (0x80..=0xffu8).chain(0x80..=0xffu8).collect();
    let values: Vec<&[u8]> = vec![b"caf\xe9", b"caf\xc3\xa9", b"\xff", b"\xfe", &long];

    for (version, port) in [(Version::V1_1, Port::TCP(0)), (Version::V2_0, Port::TCP(0)), (Version::V3_0, Port::QUIC(0))] {
        let issued = issue("localhost");
        let identity = Identity::new(vec![issued.certificate_pem.clone().into_bytes()], issued.key_pem.into_bytes());
        let server = Server::new(ServerConfig { versions: vec![version], identity: Some(identity), ..ServerConfig::default() });

        let cluster = server.run(Opaque, std::slice::from_ref(&port), 1).expect("the port did not open");
        let address = cluster.address().expect("the cluster has no address");
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("no runtime");

        let response = runtime.block_on(async {
            let client = Client::new(ClientConfig { versions: vec![version], roots: Some(vec![issued.certificate_pem.into_bytes()]), ..ClientConfig::default() });

            let target = match port {
                Port::QUIC(_) => Port::QUIC(address.port()),
                _ => Port::TCP(address.port()),
            };

            let mut connection = client.connect("localhost", target).await.expect("the client could not reach the server");
            let mut request = Message::request(Method::GET, "/", version);
            for value in &values {
                request.headers.append("x-opaque", *value);
            }

            let response = tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request))
                .await
                .expect("the server did not answer")
                .expect("the exchange failed");

            connection.close().await;
            response
        });

        cluster.close(Some(1.0));

        assert_eq!(response.status_code, Some(200), "{version}");
        assert_eq!(response.body.as_ref().and_then(Body::inline), Some(Bytes::from(values.join(&b'\n'))), "{version}: the server read different octets");
        assert_eq!(response.headers.get_all_bytes("x-opaque").collect::<Vec<_>>(), values, "{version}: the client read different octets");
        assert_eq!(response.headers.get("x-opaque"), None, "{version}: the first value is not UTF-8 and has no string view");
        assert_eq!(response.headers.get_all("x-opaque").collect::<Vec<_>>(), ["caf\u{e9}"], "{version}");
    }
}
