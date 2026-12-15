//! The local server that receives the browser after a web login.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread::sleep;
use std::time::{Duration, Instant};

use chrono::Utc;
use gg_url::{DashboardUrl, Query};
use tracing::debug;

use crate::error::{Cause, Error};
use crate::subcommands::auth::login::LoginError;
use crate::subcommands::auth::login::oauth::{dashboard_page, error_page};
use crate::utils::interrupt::CatchInterrupt;

/// How long the server waits for the browser.
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(600);

/// How long the server sleeps when no connection is waiting.
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// How long the server waits for each part of the request on a connection, as
/// Python does. A browser can open a connection that sends nothing, before the
/// one of the callback: the server drops it soon and accepts the next one.
const READ_TIMEOUT: Duration = Duration::from_millis(500);

/// How long the server waits to write its answer.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest request head that the server reads.
const MAX_HEAD_LENGTH: usize = 8 * 1024;

/// The message of a callback without a code or with a wrong state.
const INVALID_CALLBACK: &str = "Invalid code or state received from the callback.";

/// What the server does with a request.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// A path other than `/`: answered 404, and the server keeps waiting.
    NotFound(String),
    /// An error with another login's state: answered 400, and the server keeps
    /// waiting, so that a forged request cannot end the login.
    ForgedError,
    /// The dashboard sent an error code: the login fails.
    Error(String),
    /// A code without the state of this login, or no code: the login fails.
    InvalidCode,
    /// The code of this login.
    Code(String),
}

/// A server on a free port of the loopback interface.
pub(super) struct CallbackServer {
    listener: TcpListener,
    port: u16,
}

impl CallbackServer {
    /// Starts a server on a free port of `127.0.0.1`.
    pub(super) fn bind() -> Result<Self, Error> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| LoginError::NoFreePort)?;
        let port = listener
            .local_addr()
            .map_err(|_| LoginError::NoFreePort)?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|_| LoginError::NoFreePort)?;
        Ok(Self { listener, port })
    }

    /// The URI to which the dashboard sends the browser back.
    pub(super) fn redirect_uri(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    /// Waits up to 10 minutes for the browser to bring a code with `state`, and
    /// returns what `claim` makes of the code. The browser is then sent to the
    /// success page of `dashboard`, or to its error page if the login failed.
    /// Ctrl-C aborts the login, as in Python.
    pub(super) fn wait<T>(
        &self,
        state: &str,
        dashboard: &DashboardUrl,
        mut claim: impl FnMut(&str) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let deadline = Instant::now() + CALLBACK_TIMEOUT;
        let catcher = CatchInterrupt::new();
        while Instant::now() < deadline {
            if catcher.interrupted() {
                return Err(Cause::Aborted.into());
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if let Some(result) = handle(stream, state, dashboard, &mut claim) {
                        return result;
                    }
                }
                Err(error) => {
                    if error.kind() != ErrorKind::WouldBlock {
                        debug!(%error, "could not accept a connection");
                    }
                    sleep(POLL_INTERVAL);
                }
            }
        }
        Err(LoginError::BrowserTimeout {
            dashboard: dashboard.to_string(),
        }
        .into())
    }
}

/// Answers the request on `stream`. Returns the result of the login, or `None`
/// if the server must keep waiting.
fn handle<T>(
    mut stream: TcpStream,
    state: &str,
    dashboard: &DashboardUrl,
    claim: &mut impl FnMut(&str) -> Result<T, Error>,
) -> Option<Result<T, Error>> {
    let head = read_head(&mut stream)?;
    let mut words = head.lines().next().unwrap_or_default().split_whitespace();
    let (Some(method), Some(target)) = (words.next(), words.next()) else {
        respond(&mut stream, 400, None, "");
        return None;
    };
    if method != "GET" {
        respond(&mut stream, 501, None, "");
        return None;
    }
    let (message, result) = match route(target, state) {
        Route::NotFound(path) => {
            respond(
                &mut stream,
                404,
                None,
                &error_body(&format!("Invalid path: {path}")),
            );
            return None;
        }
        Route::ForgedError => {
            respond(&mut stream, 400, None, &error_body("Invalid state."));
            return None;
        }
        Route::Error(code) => {
            let message = error_message(&code, dashboard);
            (
                message.clone(),
                Err(LoginError::Callback { message }.into()),
            )
        }
        Route::InvalidCode => (
            INVALID_CALLBACK.to_owned(),
            Err(LoginError::Callback {
                message: INVALID_CALLBACK.to_owned(),
            }
            .into()),
        ),
        Route::Code(code) => match claim(&code) {
            Ok(value) => {
                let location = dashboard_page(dashboard, "authenticated");
                respond(&mut stream, 301, Some(&location), "");
                return Some(Ok(value));
            }
            Err(error) => (error.to_string(), Err(error)),
        },
    };
    respond(&mut stream, 301, Some(&error_page(dashboard, &message)), "");
    Some(result)
}

/// Reads the head of the request on `stream`: up to the empty line, within the
/// size and time limits. `None` if the request does not come.
fn read_head(stream: &mut TcpStream) -> Option<String> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(READ_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT)).ok()?;
    let mut head = Vec::new();
    let mut buffer = [0; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        if head.len() > MAX_HEAD_LENGTH {
            return None;
        }
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(length) => head.extend_from_slice(&buffer[..length]),
            Err(error) => {
                debug!(%error, "could not read the callback request");
                return None;
            }
        }
    }
    Some(String::from_utf8_lossy(&head).into_owned())
}

/// What the server does with a GET of `target`, for a login with `state`.
fn route(target: &str, state: &str) -> Route {
    let path = target.split(['?', '#']).next().unwrap_or_default();
    if path != "/" {
        return Route::NotFound(path.to_owned());
    }
    let first = |name: &str| {
        Query::of_request_target(target)
            .pairs()
            .find(|(key, value)| key == name && !value.is_empty())
            .map(|(_, value)| value.into_owned())
    };
    if let Some(error) = first("error") {
        return match first("state") {
            Some(received) if received != state => Route::ForgedError,
            _ => Route::Error(error),
        };
    }
    match (first("code"), first("state")) {
        (Some(code), Some(received)) if received == state => Route::Code(code),
        _ => Route::InvalidCode,
    }
}

/// The message of an error code that the dashboard sent.
fn error_message(code: &str, dashboard: &DashboardUrl) -> String {
    match code {
        "too_many_tokens" => format!(
            "Maximum number of personal access tokens reached. Could not provision a new \
             personal access token.\nGo to your workspace to manage your tokens: {}",
            dashboard_page(dashboard, "api/personal-access-tokens")
        ),
        "invalid_saml" => "The given SSO URL is invalid.".to_owned(),
        "invalid_scope" => "The requested scopes are invalid.".to_owned(),
        "access_denied" => "The login was cancelled in the browser.".to_owned(),
        code => format!("An unknown server error has occurred (error code: {code})."),
    }
}

/// The HTML page of an error.
fn error_body(message: &str) -> String {
    format!("<html><body><h1>Error</h1>{message}</body></html>")
}

/// Writes an HTTP/1.0 response, as Python's server does. A failure is logged:
/// the result of the login does not depend on it.
fn respond(stream: &mut TcpStream, status: u16, location: Option<&str>, body: &str) {
    let reason = match status {
        301 => "Moved Permanently",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Not Implemented",
    };
    let date = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT");
    let location = location.map_or_else(String::new, |url| format!("Location: {url}\r\n"));
    let response = format!(
        "HTTP/1.0 {status} {reason}\r\nServer: ggshield\r\nDate: {date}\r\n{location}\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    if let Err(error) = stream
        .write_all(response.as_bytes())
        .and_then(|()| stream.flush())
    {
        debug!(%error, "could not answer the callback request");
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    const STATE: &str = "%7B%22a%22%7D";

    /// GIVEN the target of a request to the callback server
    /// WHEN it is routed
    /// THEN another path is not found, an error with another state is forged, an
    /// error is the end of the login, and a code needs the state of the login.
    #[parameterized(
        other_path = { "/favicon.ico", Route::NotFound("/favicon.ico".into()) },
        other_path_with_query = { "/x?code=c", Route::NotFound("/x".into()) },
        error = { "/?error=access_denied", Route::Error("access_denied".into()) },
        error_with_state = { "/?error=e&state=%257B%2522a%2522%257D", Route::Error("e".into()) },
        forged_error = { "/?error=e&state=other", Route::ForgedError },
        code = { "/?code=c%2Fd&state=%257B%2522a%2522%257D", Route::Code("c/d".into()) },
        wrong_state = { "/?code=c&state=other", Route::InvalidCode },
        no_state = { "/?code=c", Route::InvalidCode },
        no_code = { "/?state=%257B%2522a%2522%257D", Route::InvalidCode },
        nothing = { "/", Route::InvalidCode },
    )]
    fn a_callback_request(target: &str, expected: Route) {
        assert_eq!(route(target, STATE), expected);
    }

    /// GIVEN an error code of the dashboard
    /// WHEN its message is built
    /// THEN it is the message of Python.
    #[parameterized(
        too_many_tokens = { "too_many_tokens",
            "Maximum number of personal access tokens reached. Could not provision a new \
             personal access token.\nGo to your workspace to manage your tokens: \
             https://gg.example.com/api/personal-access-tokens" },
        invalid_saml = { "invalid_saml", "The given SSO URL is invalid." },
        invalid_scope = { "invalid_scope", "The requested scopes are invalid." },
        access_denied = { "access_denied", "The login was cancelled in the browser." },
        unknown = { "boom", "An unknown server error has occurred (error code: boom)." },
    )]
    fn the_message_of_an_error_code(code: &str, expected: &str) {
        let dashboard = "https://gg.example.com".parse().expect("URL");

        assert_eq!(error_message(code, &dashboard), expected);
    }
}
