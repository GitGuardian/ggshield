use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use gg_fs::{ReadOptions, Trust, WriteOptions, create_dir_all, read_to_string_with, write_with};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::scan_pipeline::{ScanLimits, Secret};
use crate::utils::now;

/// The name of the cache file.
const FILE_NAME: &str = "scan_cache.json";
/// The largest number of results kept.
const MAX_ENTRIES: usize = 500;

/// Identifies a scan result or the limits of an instance in the cache.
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

/// The content of the cache file.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Content {
    /// When each result without secrets was stored, by key.
    #[serde(default)]
    clean_entries: HashMap<String, f64>,
    /// The limits of instances, by key.
    #[serde(default)]
    limits: HashMap<String, LimitsEntry>,
}

/// The limits of an instance, with when they were stored.
#[derive(Debug, Serialize, Deserialize)]
struct LimitsEntry {
    /// When the limits were stored, in seconds since the Unix epoch.
    stored_at: f64,
    /// The stored limits.
    #[serde(flatten)]
    limits: ScanLimits,
}

/// Keeps results without secrets and the limits of instances on disk while they are
/// fresh.
///
/// Errors are not reported: a failed lookup is a miss, and a failed store is dropped.
#[derive(Debug)]
pub struct ScanCache {
    /// The cache file.
    path: PathBuf,
    /// How long an entry stays fresh.
    ttl: Duration,
}

impl ScanCache {
    /// Returns a cache in `directory` whose entries stay fresh for `ttl`.
    pub fn new(directory: &Path, ttl: Duration) -> Self {
        Self {
            path: directory.join(FILE_NAME),
            ttl,
        }
    }

    /// Returns the result stored under `key`, or `None` on a miss.
    pub fn lookup(&self, key: &CacheKey) -> Option<Vec<Secret>> {
        let scanned_at = self.read().clean_entries.get(&key.0).copied()?;
        self.is_fresh(scanned_at, now()).then(Vec::new)
    }

    /// Records the result for `key`. A result with secrets is not recorded.
    pub fn store(&self, key: &CacheKey, secrets: &[Secret]) {
        if !secrets.is_empty() {
            return;
        }
        let mut content = self.read();
        content.clean_entries.insert(key.0.clone(), now());
        self.write(content);
    }

    /// Returns the limits stored under `key`, or `None` on a miss.
    pub fn lookup_limits(&self, key: &CacheKey) -> Option<ScanLimits> {
        let entry = self.read().limits.remove(&key.0)?;
        let limits = entry.limits;
        let positive = limits.maximum_document_size > 0
            && limits.maximum_documents_per_scan > 0
            && limits.maximum_payload_size > 0;
        (positive && self.is_fresh(entry.stored_at, now())).then_some(limits)
    }

    /// Records the limits of an instance under `key`.
    pub fn store_limits(&self, key: &CacheKey, limits: ScanLimits) {
        let mut content = self.read();
        let entry = LimitsEntry {
            stored_at: now(),
            limits,
        };
        content.limits.insert(key.0.clone(), entry);
        self.write(content);
    }

    /// Returns the content of the cache file, or an empty content if it cannot be read.
    fn read(&self) -> Content {
        let options = ReadOptions {
            trust: Trust::Caller,
            ..ReadOptions::default()
        };
        read_to_string_with(&self.path, &options)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    /// Writes `content` without its stale entries, keeping the most recent results.
    fn write(&self, mut content: Content) {
        let now = now();
        let mut clean_entries: Vec<(String, f64)> = content
            .clean_entries
            .into_iter()
            .filter(|(_, scanned_at)| self.is_fresh(*scanned_at, now))
            .collect();
        clean_entries.sort_by(|a, b| b.1.total_cmp(&a.1));
        clean_entries.truncate(MAX_ENTRIES);
        content.clean_entries = clean_entries.into_iter().collect();
        content
            .limits
            .retain(|_, entry| self.is_fresh(entry.stored_at, now));

        if let Some(directory) = self.path.parent()
            && create_dir_all(directory).is_err()
        {
            return;
        }
        let options = WriteOptions {
            durable: false,
            ..WriteOptions::private()
        };
        if let Ok(json) = serde_json::to_string(&content) {
            let _ = write_with(&self.path, json, &options);
        }
    }

    /// Whether an entry stored at `stored_at` is still fresh at `now`.
    fn is_fresh(&self, stored_at: f64, now: f64) -> bool {
        (0.0..self.ttl.as_secs_f64()).contains(&(now - stored_at))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use tempfile::{TempDir, tempdir};
    use yare::parameterized;

    use super::*;

    const TTL: Duration = Duration::from_secs(900);

    const LIMITS: ScanLimits = ScanLimits {
        maximum_document_size: 1_048_576,
        maximum_documents_per_scan: 20,
        maximum_payload_size: 2_621_440,
    };

    fn write_content(directory: &TempDir, content: &Value) {
        write_with(
            directory.path().join(FILE_NAME),
            content.to_string(),
            &WriteOptions::private(),
        )
        .expect("write");
    }

    fn secret() -> Secret {
        Secret {
            policy: "Secrets detection".to_string(),
            detector_display_name: "AWS Keys".to_string(),
            matches: Vec::new(),
            known_secret: false,
            ignore_reason: None,
            validity: None,
            incident_url: None,
            documentation_url: None,
            vault: None,
        }
    }

    /// GIVEN a scan result with or without secrets
    /// WHEN it is stored and looked up again
    /// THEN only the result without secrets is found.
    #[parameterized(
        clean = { Vec::new(), Some(0) },
        with_secret = { vec![secret()], None },
    )]
    fn only_results_without_secrets_are_kept(secrets: Vec<Secret>, expected: Option<usize>) {
        let directory = tempdir().expect("tempdir");
        let cache = ScanCache::new(directory.path(), TTL);
        let key = CacheKey::new(&["https://api.gitguardian.com", "config.py", "content"]);

        cache.store(&key, &secrets);

        assert_eq!(cache.lookup(&key).map(|secrets| secrets.len()), expected);
    }

    /// GIVEN a clean entry scanned some time before or after now
    /// WHEN it is looked up
    /// THEN it is found only while its age is within the TTL.
    #[parameterized(
        recent = { -60.0, true },
        expired = { -1000.0, false },
        in_the_future = { 60.0, false },
    )]
    fn a_clean_entry_is_found_only_while_fresh(offset: f64, found: bool) {
        let directory = tempdir().expect("tempdir");
        let key = CacheKey::new(&["document"]);
        write_content(
            &directory,
            &json!({ "clean_entries": { key.0.clone(): now() + offset } }),
        );

        let cache = ScanCache::new(directory.path(), TTL);

        assert_eq!(cache.lookup(&key).is_some(), found);
    }

    /// GIVEN a full cache
    /// WHEN another clean result is stored
    /// THEN the oldest entry is dropped and the new one is kept.
    #[test]
    fn a_full_cache_drops_its_oldest_entry() {
        let directory = tempdir().expect("tempdir");
        let now = now();
        let entries: serde_json::Map<String, Value> = (1..=MAX_ENTRIES)
            .map(|age| (format!("entry {age}"), json!(now - age as f64)))
            .collect();
        write_content(&directory, &json!({ "clean_entries": entries }));
        let cache = ScanCache::new(directory.path(), TTL);
        let key = CacheKey::new(&["new document"]);

        cache.store(&key, &[]);

        let kept = cache.read().clean_entries;
        assert_eq!(kept.len(), MAX_ENTRIES);
        assert!(kept.contains_key(&key.0));
        assert!(!kept.contains_key(&format!("entry {MAX_ENTRIES}")));
    }

    /// GIVEN a cache holding a clean entry and limits
    /// WHEN either one is stored again
    /// THEN the other one is still found.
    #[parameterized(
        clean_entry = { true },
        limits = { false },
    )]
    fn storing_one_section_keeps_the_other(store_clean_entry: bool) {
        let directory = tempdir().expect("tempdir");
        let cache = ScanCache::new(directory.path(), TTL);
        let document = CacheKey::new(&["document"]);
        let instance = CacheKey::new(&["https://api.gitguardian.com", "token"]);
        cache.store(&document, &[]);
        cache.store_limits(&instance, LIMITS);

        if store_clean_entry {
            cache.store(&CacheKey::new(&["other document"]), &[]);
        } else {
            cache.store_limits(&CacheKey::new(&["https://other.example", "token"]), LIMITS);
        }

        assert!(cache.lookup(&document).is_some());
        assert_eq!(cache.lookup_limits(&instance), Some(LIMITS));
    }

    /// GIVEN stored limits with a zero value
    /// WHEN they are looked up
    /// THEN they are not found, so the scanner fetches them again.
    #[test]
    fn limits_with_a_zero_are_not_found() {
        let directory = tempdir().expect("tempdir");
        let cache = ScanCache::new(directory.path(), TTL);
        let key = CacheKey::new(&["https://api.gitguardian.com", "token"]);

        cache.store_limits(
            &key,
            ScanLimits {
                maximum_documents_per_scan: 0,
                ..LIMITS
            },
        );

        assert_eq!(cache.lookup_limits(&key), None);
    }
}
