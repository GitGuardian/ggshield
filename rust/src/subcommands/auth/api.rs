//! The calls of `ggshield auth` to the GitGuardian API that the library lacks.
//!
//! The library has no call for `POST /v1/token/revoke`, the request of Python.

use gitguardian_api::bytes::Bytes;
use gitguardian_api::error::{ApiError, BuildError};
use gitguardian_api::http::{Method, Request, Response, StatusCode};
use gitguardian_api::{ApiCall, ApiConfig};

/// `POST /v1/token/revoke`: revokes the token that the client sends. Fails with
/// the status of the answer if it is not 204.
pub struct RevokeToken;

impl ApiCall for RevokeToken {
    type Output = ();

    fn build(&self, config: &ApiConfig) -> Result<Request<Bytes>, BuildError> {
        let url = config.endpoint("v1/token/revoke")?;
        Ok(config.request(Method::POST, &url).body(Bytes::new())?)
    }

    fn parse(&self, response: Response<Bytes>) -> Result<Self::Output, ApiError> {
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(());
        }
        Err(ApiError::Status {
            status: response.status(),
            detail: String::from_utf8_lossy(response.body()).into_owned(),
        })
    }
}
