//! The calls of `ggshield auth login` to the GitGuardian API.
//!
//! The library's `CreateOAuthToken` is not used: it sends an `Authorization`
//! header, and it requires fields that the answer of the server may leave out.

use gitguardian_api::bytes::Bytes;
use gitguardian_api::error::{ApiError, BuildError};
use gitguardian_api::http::header::CONTENT_TYPE;
use gitguardian_api::http::{HeaderValue, Method, Request, Response};
use gitguardian_api::{ApiCall, ApiConfig};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// The length of the start of a body that an error message shows.
const SNIPPET_LENGTH: usize = 100;

/// The details of a token that `GET /v1/token` returns. Only these are read.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TokenDetails {
    pub account_id: u64,
    pub name: String,
    #[serde(rename = "type")]
    pub token_type: String,
    pub expire_at: Option<String>,
    #[serde(default)]
    pub scope: Vec<String>,
}

/// `GET /v1/token`: the details of the token that the client sends. `None` if
/// the status is not a success: the token is not valid.
pub struct CurrentTokenDetails;

impl ApiCall for CurrentTokenDetails {
    type Output = Option<TokenDetails>;

    fn build(&self, config: &ApiConfig) -> Result<Request<Bytes>, BuildError> {
        let url = config.endpoint("v1/token")?;
        Ok(config.request(Method::GET, &url).body(Bytes::new())?)
    }

    fn parse(&self, response: Response<Bytes>) -> Result<Self::Output, ApiError> {
        if !response.status().is_success() {
            return Ok(None);
        }
        json(&response).map(Some)
    }
}

/// What `POST /v1/oauth/token` answered.
#[derive(Debug, PartialEq, Eq)]
pub enum Exchanged {
    /// The status is not a success. `detail` is the message of the server.
    Refused { detail: Option<String> },
    /// The token, and whether the server shortened the lifetime that was asked.
    Token { key: String, downsized: bool },
}

/// `POST /v1/oauth/token`: exchanges an authorization code for a token. The
/// request has no `Authorization` header: the code and the PKCE verifier are the
/// proof.
pub struct ExchangeCode {
    /// The form-encoded body.
    pub form: String,
}

impl ApiCall for ExchangeCode {
    type Output = Exchanged;

    fn build(&self, config: &ApiConfig) -> Result<Request<Bytes>, BuildError> {
        let url = config.endpoint("v1/oauth/token")?;
        let mut builder = Request::builder().method(Method::POST).uri(url.as_str());
        if let Some(headers) = builder.headers_mut() {
            for (name, value) in config.headers() {
                headers.append(name, value.clone());
            }
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            );
        }
        Ok(builder.body(Bytes::from(self.form.clone()))?)
    }

    fn parse(&self, response: Response<Bytes>) -> Result<Self::Output, ApiError> {
        #[derive(Deserialize)]
        struct Created {
            key: String,
            #[serde(default)]
            expire_at_downsized: Value,
        }
        let value: Value = json(&response)?;
        if !response.status().is_success() {
            let detail = value.get("detail").map(|detail| match detail {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            });
            return Ok(Exchanged::Refused { detail });
        }
        let created: Created =
            serde_json::from_value(value).map_err(|source| ApiError::Deserialize {
                status: response.status(),
                source,
            })?;
        Ok(Exchanged::Token {
            key: created.key,
            downsized: created.expire_at_downsized.as_bool().unwrap_or(false),
        })
    }
}

/// The body of `response` as JSON. A body that is not JSON, such as the HTML page
/// of a proxy, fails with the start of the body, if it has one.
fn json<T: DeserializeOwned>(response: &Response<Bytes>) -> Result<T, ApiError> {
    let value = serde_json::from_slice::<Value>(response.body()).map_err(|error| {
        let snippet = snippet(response.body());
        let source = if snippet.is_empty() {
            error
        } else {
            serde::de::Error::custom(format!("{error}. Response body: {snippet}"))
        };
        ApiError::Deserialize {
            status: response.status(),
            source,
        }
    })?;
    serde_json::from_value(value).map_err(|source| ApiError::Deserialize {
        status: response.status(),
        source,
    })
}

/// The start of `body` for an error message: its first 100 characters, with each
/// run of white space as one space.
fn snippet(body: &[u8]) -> String {
    String::from_utf8_lossy(body)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(SNIPPET_LENGTH)
        .collect()
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    fn response(status: u16, body: &str) -> Response<Bytes> {
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(Bytes::from(body.to_owned()))
            .expect("response")
    }

    /// GIVEN an answer of `GET /v1/token`
    /// WHEN it is parsed
    /// THEN a failed status is a rejected token, and JSON gives the details.
    #[test]
    fn the_answer_about_a_token() {
        let details = r#"{"account_id": 1, "name": "n", "type": "personal_access_token",
            "expire_at": "2099-06-15T23:30:00-05:00", "scope": ["scan"], "extra": 1}"#;

        assert_eq!(
            CurrentTokenDetails
                .parse(response(401, "{}"))
                .expect("answer"),
            None
        );
        assert_eq!(
            CurrentTokenDetails
                .parse(response(200, details))
                .expect("answer"),
            Some(TokenDetails {
                account_id: 1,
                name: "n".into(),
                token_type: "personal_access_token".into(),
                expire_at: Some("2099-06-15T23:30:00-05:00".into()),
                scope: vec!["scan".into()],
            })
        );
    }

    /// GIVEN an answer that is not JSON, such as the page of a proxy
    /// WHEN it is parsed
    /// THEN the error shows the first 100 characters of the body, if any.
    #[parameterized(
        html = { "<html>\n <body>Proxy</body></html>", Some("<html> <body>Proxy</body></html>".to_owned()) },
        long = { &format!("<html>{}</html>", "x".repeat(200)), Some(format!("<html>{}", "x".repeat(94))) },
        empty = { "", None },
    )]
    fn a_body_that_is_not_json(body: &str, snippet: Option<String>) {
        let error = CurrentTokenDetails
            .parse(response(200, body))
            .expect_err("not JSON")
            .to_string();

        match snippet {
            Some(snippet) => assert!(
                error.ends_with(&format!(". Response body: {snippet}")),
                "{error}"
            ),
            None => assert!(!error.contains("Response body"), "{error}"),
        }
    }

    /// GIVEN an answer of `POST /v1/oauth/token`
    /// WHEN it is parsed
    /// THEN it is the token, or the refusal of the server.
    #[parameterized(
        refused_with_detail = {
            400, r#"{"detail": "Invalid code"}"#,
            Exchanged::Refused { detail: Some("Invalid code".into()) }
        },
        refused_without_detail = { 400, "{}", Exchanged::Refused { detail: None } },
        downsized_missing = {
            200, r#"{"key": "k"}"#,
            Exchanged::Token { key: "k".into(), downsized: false }
        },
        downsized = {
            200, r#"{"key": "k", "expire_at_downsized": true}"#,
            Exchanged::Token { key: "k".into(), downsized: true }
        },
    )]
    fn the_answer_of_the_exchange(status: u16, body: &str, expected: Exchanged) {
        let call = ExchangeCode {
            form: String::new(),
        };

        assert_eq!(
            call.parse(response(status, body)).expect("answer"),
            expected
        );
    }

    /// GIVEN an answer of `POST /v1/oauth/token` that is not JSON, or has no token
    /// WHEN it is parsed
    /// THEN it is an error.
    #[parameterized(
        not_json = { 502, "<html>Bad gateway</html>" },
        no_key = { 200, r#"{"expire_at_downsized": true}"# },
    )]
    fn an_unexpected_answer_of_the_exchange(status: u16, body: &str) {
        let call = ExchangeCode {
            form: String::new(),
        };

        assert!(call.parse(response(status, body)).is_err());
    }

    /// GIVEN an API config with a token and a user agent
    /// WHEN the exchange request is built
    /// THEN it is a form POST with the user agent and without `Authorization`.
    #[test]
    fn the_exchange_sends_no_authorization() {
        let api_url = "https://gg.example.com/exposed".parse().expect("URL");
        let mut config = ApiConfig::with_api_url("secret", &api_url).expect("config");
        config.headers_mut().insert(
            gitguardian_api::http::header::USER_AGENT,
            HeaderValue::from_static("ggshield/1"),
        );

        let request = ExchangeCode {
            form: "code=c".into(),
        }
        .build(&config)
        .expect("request");

        assert_eq!(
            request.uri().to_string(),
            "https://gg.example.com/exposed/v1/oauth/token"
        );
        assert!(
            request
                .headers()
                .get(gitguardian_api::http::header::AUTHORIZATION)
                .is_none()
        );
        assert_eq!(request.headers()["user-agent"], "ggshield/1");
        assert_eq!(
            request.headers()[CONTENT_TYPE],
            "application/x-www-form-urlencoded"
        );
        assert_eq!(request.body().as_ref(), b"code=c");
    }

    /// GIVEN the body of a response
    /// WHEN its snippet is built
    /// THEN runs of white space are one space, the ends are trimmed, and only the
    /// first 100 characters are kept.
    #[parameterized(
        html = { "<html>\n  <body>Oops</body>\n</html>\n", "<html> <body>Oops</body> </html>" },
        empty = { " \n\t", "" },
        long = { &"é".repeat(150), &"é".repeat(100) },
    )]
    fn the_snippet_of_a_body(body: &str, expected: &str) {
        assert_eq!(snippet(body.as_bytes()), expected);
    }
}
