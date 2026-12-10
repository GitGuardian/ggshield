use sha2::{Digest, Sha256};

/// Identifies an entry of a cache: the SHA-256 of its parts, in lowercase hex.
/// A NUL separates the parts, so that no part can be shifted into another to
/// give the same key. The Python ggshield derives its keys the same way.
#[derive(Debug, Clone)]
pub struct CacheKey(String);

impl CacheKey {
    /// Returns the key for `parts`.
    pub fn new(parts: &[&str]) -> Self {
        Self(format!("{:x}", Sha256::digest(parts.join("\0"))))
    }

    /// Returns the key as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
