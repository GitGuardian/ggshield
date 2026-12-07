use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
pub mod test_utils;

/// Returns the current time in seconds since the Unix epoch.
pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs_f64())
        .unwrap_or(0.0)
}
