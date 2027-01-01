//! Pure-Rust AWS S3 Signature Version 4 (SigV4) presigned URL generator for Cloudflare R2.
//!
//! Ensures clients upload and stream encrypted media chunks directly to/from R2
//! with zero disk storage or bandwidth proxying on the Mac mini host.

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::config::R2Config;

type HmacSha256 = Hmac<Sha256>;

/// RFC 3986 unreserved characters are left unencoded by AWS SigV4.
const SIGV4_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

#[derive(Debug, Error)]
pub enum R2PresignError {
    #[error("invalid R2 endpoint URL: {0}")]
    InvalidEndpoint(String),
    #[error("invalid object key: {0}")]
    InvalidObjectKey(String),
    #[error("signing failure")]
    SigningFailed,
}

#[derive(Debug, Clone, Copy)]
pub enum PresignMethod {
    Put,
    Get,
}

impl PresignMethod {
    fn as_str(self) -> &'static str {
        match self {
            PresignMethod::Put => "PUT",
            PresignMethod::Get => "GET",
        }
    }
}

/// Generates a Cloudflare R2 SigV4 presigned URL (`region = "auto"`, `service = "s3"`).
pub fn presign_r2_url(
    cfg: &R2Config,
    method: PresignMethod,
    object_key: &str,
    expires_secs: u64,
    now: DateTime<Utc>,
) -> Result<String, R2PresignError> {
    if object_key.is_empty()
        || object_key.starts_with('/')
        || object_key.contains("..")
        || object_key.contains('\\')
    {
        return Err(R2PresignError::InvalidObjectKey(object_key.to_owned()));
    }

    let endpoint = Url::parse(&cfg.endpoint_url)
        .map_err(|e| R2PresignError::InvalidEndpoint(e.to_string()))?;
    let host = endpoint
        .host_str()
        .ok_or_else(|| R2PresignError::InvalidEndpoint("missing host".into()))?;
    let host_header = match endpoint.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };

    let region = "auto";
    let service = "s3";
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let credential = format!("{}/{credential_scope}", cfg.access_key_id);

    // Path-style canonical URI: /<bucket>/<encoded-segments>
    let encoded_key = object_key
        .split('/')
        .map(|seg| utf8_percent_encode(seg, SIGV4_ENCODE_SET).to_string())
        .collect::<Vec<_>>()
        .join("/");
    let encoded_bucket = utf8_percent_encode(&cfg.bucket_name, SIGV4_ENCODE_SET).to_string();
    let canonical_uri = format!("/{encoded_bucket}/{encoded_key}");

    let mut query_params = vec![
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
        ("X-Amz-Credential", credential),
        ("X-Amz-Date", amz_date.clone()),
        ("X-Amz-Expires", expires_secs.clamp(60, 604_800).to_string()),
        ("X-Amz-SignedHeaders", "host".to_owned()),
    ];
    query_params.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_query = query_params
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                utf8_percent_encode(k, SIGV4_ENCODE_SET),
                utf8_percent_encode(v, SIGV4_ENCODE_SET)
            )
        })
        .collect::<Vec<_>>()
        .join("&");

    let canonical_headers = format!("host:{host_header}\n");
    let signed_headers = "host";
    let payload_hash = "UNSIGNED-PAYLOAD";

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.as_str(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}"
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", cfg.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let base = cfg.endpoint_url.trim_end_matches('/');
    Ok(format!(
        "{base}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"
    ))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, R2PresignError> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| R2PresignError::SigningFailed)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn presign_generates_valid_sigv4_r2_url() {
        let cfg = R2Config {
            bucket_name: "telepathy-media-encrypted".into(),
            access_key_id: "TESTACCESSKEY".into(),
            secret_access_key: "TESTSECRETKEY".into(),
            endpoint_url: "https://exampleacct.r2.cloudflarestorage.com".into(),
            presign_upload_ttl_secs: 900,
            presign_download_ttl_secs: 900,
            max_object_bytes: 512 * 1024 * 1024,
        };
        let ts = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let url = presign_r2_url(&cfg, PresignMethod::Put, "blobs/01JTEST", 900, ts).unwrap();
        assert!(url.starts_with(
            "https://exampleacct.r2.cloudflarestorage.com/telepathy-media-encrypted/blobs/01JTEST?"
        ));
        assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(url.contains("X-Amz-Expires=900"));
        assert!(url.contains("X-Amz-Signature="));
        assert!(!url.contains("TESTSECRETKEY"));
    }

    #[test]
    fn presign_rejects_path_traversal_keys() {
        let cfg = R2Config {
            bucket_name: "b".into(),
            access_key_id: "k".into(),
            secret_access_key: "s".into(),
            endpoint_url: "https://exampleacct.r2.cloudflarestorage.com".into(),
            presign_upload_ttl_secs: 900,
            presign_download_ttl_secs: 900,
            max_object_bytes: 1024,
        };
        assert!(presign_r2_url(&cfg, PresignMethod::Get, "../etc/passwd", 300, Utc::now()).is_err());
    }
}
