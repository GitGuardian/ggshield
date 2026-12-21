//! The discovery cache file, which the Python AI hook reads.

use gg_fs::locations::{Dir, Locations};
use gg_fs::{create_dir_all, write};
use gitguardian_api::models::ai_discovery::AiDiscovery;
use tracing::warn;

use crate::ai_agent::to_ascii_json;

/// The name of the discovery cache file in the cache directory of ggshield.
const CACHE_FILE_NAME: &str = "ai_discovery.json";

/// Writes `discovery` to `ai_discovery.json` in the cache directory of
/// ggshield, as JSON indented by 4 spaces with the characters outside ASCII
/// escaped, as Python writes it. The Python AI hook reads the file with the
/// encoding of the system, which on Windows cannot decode every UTF-8
/// character. The file is replaced at once, so a reader never sees it half
/// written. A file that cannot be written is logged and left as it is.
///
/// Panics if `discovery` cannot be serialized, which its model does not allow.
pub fn save_cache(discovery: &AiDiscovery) {
    let directory = match Locations::current().dir(Dir::Cache) {
        Ok(directory) => directory,
        Err(error) => {
            warn!("no discovery cache is written: {error}");
            return;
        }
    };
    let text = to_ascii_json(discovery, b"    ");
    let path = directory.join(CACHE_FILE_NAME);
    if let Err(error) = create_dir_all(&directory).and_then(|()| write(&path, text)) {
        warn!(
            "cannot write the discovery cache {}: {error}",
            path.display()
        );
    }
}
