//! What the API says of the instance and of the token: the answer of the health
//! check, and the current token when the API lets the token read itself. Used by
//! `api-status` and `machine doctor`.

use gitguardian_api::api::v1::api_token::RetrieveCurrentApiToken;
use gitguardian_api::bytes::Bytes;
use gitguardian_api::error::{ApiError, BuildError};
use gitguardian_api::http::header::CONTENT_TYPE;
use gitguardian_api::http::{Request, Response, StatusCode};
use gitguardian_api::models::health_status::HealthStatus;
use gitguardian_api::versions::Versions;
use gitguardian_api::{ApiCall, ApiConfig};
use serde::Deserialize;

/// What `GET /v1/health` answered, whatever its status.
#[derive(Debug, PartialEq, Eq)]
pub struct Health {
    /// The HTTP status of the answer.
    pub status: StatusCode,
    /// The message of the API, or else the whole body.
    pub detail: String,
    /// The versions that the API reported.
    pub versions: Versions,
}

impl Health {
    /// Returns the health that `answer` and `versions` describe. An answer with any
    /// status or content type is a result: a rejected key, an unavailable API or
    /// the HTML page of a proxy is a status to show, not an error.
    pub fn new(answer: Result<HealthStatus, ApiError>, versions: Versions) -> Self {
        let (status, detail) = match answer {
            Ok(health) => (StatusCode::OK, health.detail),
            Err(error @ ApiError::Status { status, .. }) => {
                (status, error.detail().unwrap_or_default().into_owned())
            }
            Err(ApiError::Deserialize { status, body, .. }) => {
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        Self {
            status,
            detail,
            versions,
        }
    }
}

/// The fields of the current token that ggshield reads. Only these are read, so
/// that a token type or status that a newer API adds does not fail the command.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct CurrentToken {
    /// The workspace of the token.
    pub workspace_id: u64,
    /// The scopes that the token grants. Empty when the API leaves them out.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// `GET /v1/api_tokens/self`. `None` unless the API answers 200 with JSON, because
/// a token may not be allowed to read itself.
pub struct CurrentTokenIfReadable;

impl ApiCall for CurrentTokenIfReadable {
    type Output = Option<CurrentToken>;

    fn build(&self, config: &ApiConfig) -> Result<Request<Bytes>, BuildError> {
        RetrieveCurrentApiToken.build(config)
    }

    fn parse(&self, response: Response<Bytes>) -> Result<Self::Output, ApiError> {
        if response.status() != StatusCode::OK || !is_json(&response) {
            return Ok(None);
        }
        serde_json::from_slice(response.body())
            .map(Some)
            .map_err(|source| ApiError::Deserialize {
                status: response.status(),
                body: response.body().clone(),
                source,
            })
    }
}

fn is_json(response: &Response<Bytes>) -> bool {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
}

#[cfg(test)]
mod tests {
    use gitguardian_api::api::v1::health::CheckHealth;
    use yare::parameterized;

    use super::*;

    fn response(status: StatusCode, content_type: &str, body: &'static str) -> Response<Bytes> {
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, content_type)
            .body(Bytes::from_static(body.as_bytes()))
            .expect("response")
    }

    /// GIVEN an answer of the health check
    /// WHEN the health is read from it
    /// THEN its status is the status of the answer, and its detail is the message
    /// of the API, or else the whole body.
    #[parameterized(
        healthy = { StatusCode::OK, "application/json", r#"{"detail": "Valid API key."}"#, "Valid API key." },
        rejected = { StatusCode::UNAUTHORIZED, "application/json", r#"{"detail": "Invalid API key."}"#, "Invalid API key." },
        proxy_error = { StatusCode::BAD_GATEWAY, "text/html", "<html>Bad gateway</html>", "<html>Bad gateway</html>" },
        proxy_page = { StatusCode::OK, "text/html", "<html>Login</html>", "<html>Login</html>" },
    )]
    fn the_health_of_an_answer(
        status: StatusCode,
        content_type: &str,
        body: &'static str,
        expected: &str,
    ) {
        let answer = CheckHealth.parse(response(status, content_type, body));

        let health = Health::new(answer, Versions::default());

        assert_eq!((health.status, health.detail.as_str()), (status, expected));
    }

    /// GIVEN the API answers 200 with the current token, of a type and a status that
    /// this version does not know
    /// WHEN the answer is parsed
    /// THEN the workspace and the scopes are read.
    #[test]
    fn a_token_of_an_unknown_type_is_read() {
        let response = response(
            StatusCode::OK,
            "application/json",
            r#"{"id": "5ddaad0c-5a0c-4674-beb5-1cd198d13360", "name": "token",
                "workspace_id": 42, "type": "new_type", "status": "new_status",
                "created_at": "2026-01-01T00:00:00Z", "scopes": ["scan", "new:scope"]}"#,
        );

        let token = CurrentTokenIfReadable.parse(response).expect("token");

        assert_eq!(
            token,
            Some(CurrentToken {
                workspace_id: 42,
                scopes: vec!["scan".into(), "new:scope".into()],
            })
        );
    }

    /// GIVEN the API does not answer 200 with JSON to the request for the current
    /// token
    /// WHEN the answer is parsed
    /// THEN there is no token, and no error.
    #[parameterized(
        forbidden = { StatusCode::FORBIDDEN, "application/json", r#"{"detail": "Forbidden"}"# },
        unauthorized = { StatusCode::UNAUTHORIZED, "application/json", r#"{"detail": "Invalid API key."}"# },
        html = { StatusCode::OK, "text/html", "<html>Proxy</html>" },
    )]
    fn an_unreadable_token_is_none(status: StatusCode, content_type: &str, body: &'static str) {
        let token = CurrentTokenIfReadable
            .parse(response(status, content_type, body))
            .expect("no error");

        assert_eq!(token, None);
    }

    /// GIVEN the API answers 200 with JSON that is not a token
    /// WHEN the answer is parsed
    /// THEN it is an error.
    #[test]
    fn an_invalid_token_is_an_error() {
        let response = response(
            StatusCode::OK,
            "application/json",
            r#"{"workspace_id": "x"}"#,
        );

        let error = CurrentTokenIfReadable.parse(response).expect_err("error");

        assert!(matches!(
            error,
            ApiError::Deserialize {
                status: StatusCode::OK,
                ..
            }
        ));
    }
}
