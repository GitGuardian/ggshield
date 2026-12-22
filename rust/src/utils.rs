#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use getrandom::getrandom;
use gitguardian_api::http::HeaderValue;

use crate::error::{Cause, Error};

pub mod ascii_json;
pub mod browser;
pub mod interrupt;
#[cfg(unix)]
pub mod run_as_user;
pub mod temporary_directory;
#[cfg(test)]
pub mod test_utils;

/// Returns `path` with a leading `~` replaced with `home`, as Python's
/// `Path.expanduser` does for the current user. `~user` is not expanded.
pub fn expand_tilde(path: &Path, home: &Path) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    match text.strip_prefix('~') {
        Some("") => home.to_path_buf(),
        Some(rest) if rest.starts_with(['/', '\\']) => {
            home.join(rest.trim_start_matches(['/', '\\']))
        }
        _ => path.to_path_buf(),
    }
}

/// The access to a file that [`has_access`] checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAccess {
    Read,
    Write,
}

/// Whether the user may access `path` in the way of `access`, by the permissions of
/// the file, without opening it. On Windows, a file is always readable, and
/// writable unless it is read-only.
#[cfg(unix)]
pub fn has_access(path: &Path, access: FileAccess) -> bool {
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mode = match access {
        FileAccess::Read => libc::R_OK,
        FileAccess::Write => libc::W_OK,
    };
    // SAFETY: the path is NUL-terminated.
    unsafe { libc::access(path.as_ptr(), mode) == 0 }
}

/// Whether the user may access `path` in the way of `access`, by the permissions of
/// the file, without opening it. On Windows, a file is always readable, and
/// writable unless it is read-only.
#[cfg(windows)]
pub fn has_access(path: &Path, access: FileAccess) -> bool {
    match access {
        FileAccess::Read => true,
        FileAccess::Write => {
            gg_fs::metadata(path).is_ok_and(|metadata| !metadata.permissions().readonly())
        }
    }
}

/// Returns `length` characters drawn at random from `characters`, each with the
/// same chance. `characters` holds ASCII characters only, at most 256 of them.
///
/// # Panics
///
/// Panics if `characters` is empty.
pub fn random_string(characters: &[u8], length: usize) -> Result<String, Error> {
    // Bytes at or above the limit are dropped, so that each character has the same
    // chance.
    let limit = 256 - 256 % characters.len();
    let mut text = String::with_capacity(length);
    let mut bytes = [0u8; 64];
    while text.len() < length {
        getrandom(&mut bytes).map_err(|_| Error::from(Cause::Internal))?;
        for byte in bytes {
            let byte = usize::from(byte);
            if byte < limit && text.len() < length {
                text.push(char::from(characters[byte % characters.len()]));
            }
        }
    }
    Ok(text)
}

/// Returns the parts of `path` between slashes, without the empty and `.` ones.
pub fn path_segments(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect()
}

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
