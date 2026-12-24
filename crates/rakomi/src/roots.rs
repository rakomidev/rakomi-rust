//! The certificate authorities the built-in transport trusts.

use ureq::tls::{parse_pem, Certificate, PemItem, RootCerts};

/// Mozilla's roots and the certificates of `pem`. ureq replaces its roots with the ones it is given and skips a
/// certificate it cannot read, so the roots are put together, and every certificate is checked, here.
pub(crate) fn with_extra(pem: &[Vec<u8>]) -> Result<RootCerts, &'static str> {
    let mut certificates: Vec<Certificate<'static>> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|der| Certificate::from_der(der).to_owned())
        .collect();
    for pem in pem {
        let mut found = false;
        for item in parse_pem(pem) {
            let Ok(PemItem::Certificate(certificate)) = item else {
                return Err("extra_root_certificates takes PEM certificates only");
            };
            let der = certificate.der().into();
            webpki::anchor_from_trusted_cert(&der)
                .map_err(|_| "extra_root_certificates holds a certificate that cannot be read")?;
            certificates.push(certificate);
            found = true;
        }
        if !found {
            return Err("extra_root_certificates holds no PEM certificate");
        }
    }
    Ok(certificates.into())
}
