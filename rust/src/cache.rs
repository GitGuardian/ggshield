//! The caches that ggshield keeps in its cache directory, and the key that
//! identifies their entries.

pub mod auth_check;
mod cache_key;

pub use cache_key::CacheKey;
