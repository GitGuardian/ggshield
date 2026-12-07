use std::time::{SystemTime, UNIX_EPOCH};

use gitguardian_api::http::HeaderValue;

pub mod browser;
pub mod interrupt;
#[cfg(test)]
pub mod test_utils;

/// Returns the current time in seconds since the Unix epoch.
pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs_f64())
        .unwrap_or(0.0)
}

/// Returns `value` as a header value in latin-1, which is how the server reads
/// headers, or `None` if latin-1 or a header cannot hold it.
pub fn latin1_header_value(value: &str) -> Option<HeaderValue> {
    let bytes: Option<Vec<u8>> = value
        .chars()
        .map(|character| u8::try_from(character).ok())
        .collect();
    HeaderValue::from_bytes(&bytes?).ok()
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN a value with an accent, a value that latin-1 cannot hold and a value
    /// with a control character
    /// WHEN the header value is built
    /// THEN the accent is one latin-1 byte, and the other two have no header.
    #[parameterized(
        ascii = { "user", Some(b"user".as_slice()) },
        accent = { "café", Some(b"caf\xe9".as_slice()) },
        outside_latin1 = { "用户", None },
        control_character = { "a\nb", None },
    )]
    fn header_values_are_latin1(value: &str, expected: Option<&[u8]>) {
        let header = latin1_header_value(value);

        assert_eq!(header.as_ref().map(HeaderValue::as_bytes), expected);
    }
}
