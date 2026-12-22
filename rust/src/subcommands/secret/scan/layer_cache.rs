//! The image layers that earlier scans found without secrets.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use gg_fs::{create_dir_all, read_to_string, write};
use tracing::warn;

use crate::error::Error;
use crate::scan_pipeline::{OutputHandler, ScanEvent, SkipReason, Skipped, Summary};

/// Keeps the ids of the layers without secrets on disk, for one version of the secrets
/// engine. The Python ggshield reads and writes the same file.
///
/// Failures to read or write the file are logged only.
pub struct LayerCache {
    path: PathBuf,
    layer_ids: BTreeSet<String>,
}

impl LayerCache {
    /// Reads the cache of `engine_version` in `directory`, the cache directory of
    /// ggshield. A file that cannot be read gives an empty cache.
    pub fn load(directory: &Path, engine_version: &str) -> Self {
        let path = directory
            .join("docker")
            .join(format!("{engine_version}.json"));
        let layer_ids = match read_to_string(&path) {
            Ok(content) => serde_json::from_str(&content)
                .inspect_err(|error| warn!("{}: invalid layer cache: {error}", path.display()))
                .unwrap_or_default(),
            Err(error) => {
                if error.kind() != ErrorKind::NotFound {
                    warn!("the layer cache could not be read: {error}");
                }
                BTreeSet::new()
            }
        };
        Self { path, layer_ids }
    }

    /// Whether an earlier scan found the layer `id` without secrets.
    pub fn contains(&self, id: &str) -> bool {
        self.layer_ids.contains(id)
    }

    /// Adds the layer `id` and writes the file.
    fn add(&mut self, id: String) {
        self.layer_ids.insert(id);
        if let Err(error) = self.save() {
            warn!("the layer cache could not be written: {error}");
        }
    }

    fn save(&self) -> Result<(), gg_fs::Error> {
        if let Some(directory) = self.path.parent() {
            create_dir_all(directory)?;
        }
        let content = serde_json::to_string(&self.layer_ids).expect("a set of texts serializes");
        write(&self.path, content)
    }
}

/// Adds each layer to a `LayerCache` when its events end without a reported secret or a
/// failed request, unless the layer is damaged. Ignored secrets and skipped files do not
/// count, as in the Python ggshield.
pub struct LayerCacheOutputHandler {
    layer_cache: LayerCache,
    /// The id of the layer whose events are handled, as long as nothing prevents it
    /// from being cached.
    clean_layer: Option<String>,
}

impl LayerCacheOutputHandler {
    /// Returns the handler that adds layers to `layer_cache`.
    pub fn new(layer_cache: LayerCache) -> Self {
        Self {
            layer_cache,
            clean_layer: None,
        }
    }

    /// Adds the layer whose events ended to the cache, if it is clean.
    fn finish_layer(&mut self) {
        if let Some(id) = self.clean_layer.take() {
            self.layer_cache.add(id);
        }
    }
}

impl OutputHandler for LayerCacheOutputHandler {
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error> {
        match event {
            ScanEvent::Layer(layer) => {
                self.finish_layer();
                if !layer.already_scanned {
                    self.clean_layer = Some(layer.id.clone());
                }
            }
            ScanEvent::Scanned(scanned) if !scanned.secrets.is_empty() => self.clean_layer = None,
            ScanEvent::Error { .. }
            | ScanEvent::Skipped(Skipped {
                reason: SkipReason::Damaged(_),
                ..
            }) => self.clean_layer = None,
            ScanEvent::Started(_)
            | ScanEvent::Scanned(_)
            | ScanEvent::Skipped(_)
            | ScanEvent::SubScan(_) => {}
        }
        Ok(())
    }

    fn process_scan(mut self, _summary: &Summary) -> Result<(), Error> {
        self.finish_layer();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::error::Cause;
    use crate::scan_pipeline::Layer;
    use crate::utils::test_utils::{scanned, secret};

    fn layer(id: &str) -> ScanEvent {
        ScanEvent::Layer(Layer {
            id: id.to_string(),
            already_scanned: false,
        })
    }

    /// GIVEN the events of the image config with a secret, then of layers that are
    /// clean, hold a secret, failed to scan, are damaged, or were scanned before
    /// WHEN the scan ends
    /// THEN the clean layers are in the cache file, the last one included, next to the
    /// layer of the earlier scan.
    #[test]
    fn only_clean_layers_are_cached() {
        let directory = tempdir().expect("tempdir");
        let mut layer_cache = LayerCache::load(directory.path(), "2.1");
        layer_cache.add("earlier".to_string());
        let mut handler = LayerCacheOutputHandler::new(layer_cache);
        let events = [
            ScanEvent::Scanned(scanned("config", vec![secret("AWS Keys", "a1")])),
            layer("clean"),
            ScanEvent::Scanned(scanned("a", Vec::new())),
            layer("leaking"),
            ScanEvent::Scanned(scanned("b", vec![secret("AWS Keys", "a1")])),
            ScanEvent::Scanned(scanned("c", Vec::new())),
            layer("failed"),
            ScanEvent::Error {
                files: Vec::new(),
                error: Cause::Internal.into(),
            },
            layer("damaged"),
            ScanEvent::Skipped(Skipped {
                origin: scanned("d", Vec::new()).origin,
                reason: SkipReason::Damaged("bad header".to_string()),
            }),
            ScanEvent::Layer(Layer {
                id: "earlier".to_string(),
                already_scanned: true,
            }),
            layer("last"),
        ];

        for event in &events {
            handler.on_event(event).expect("handled");
        }
        handler.process_scan(&Summary::default()).expect("finished");

        let cached = LayerCache::load(directory.path(), "2.1").layer_ids;
        let expected = ["clean", "earlier", "last"].map(str::to_string);
        assert_eq!(cached, BTreeSet::from(expected));
    }
}
