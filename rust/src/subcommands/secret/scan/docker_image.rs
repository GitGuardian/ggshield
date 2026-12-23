//! The image archives that `docker save` writes, as the input of a scan.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, copy};
use std::iter::once;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use flate2::read::MultiGzDecoder;
use gg_fs::paths::lexical_clean;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, from_slice};
use tar::{Archive, Entry, EntryType};
use zstd::Decoder as ZstdDecoder;

use crate::error::{Cause, Error};
use crate::scan_pipeline::{
    Exclusions, FileSection, InputItem, Layer, Origin, ReportScan, ScanInput, Scannable,
    SkipReason, Skipped, check_encoded_size, is_binary,
};
use crate::subcommands::secret::scan::layer_cache::LayerCache;
use crate::utils::ascii_json::to_ascii_json;
use crate::utils::path_segments;

const MANIFEST_NAME: &str = "manifest.json";

/// The name of the image config in the reports.
const CONFIG_NAME: &str = "Dockerfile or build-args";

/// The first bytes of a gzip file.
const GZIP_MAGIC: [u8; 2] = [0x1F, 0x8B];

/// The first bytes of a zstd file.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// The largest number of links between a name in the archive and its file.
const MAX_LINKS: usize = 40;

/// The build commands that make a layer worth a scan.
static SCANNED_COMMAND: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(copy|add)\b").expect("valid command pattern"));

/// A top directory of an image that is not scanned.
struct BannedDirectory {
    path: &'static str,
    /// The beginnings of the paths in the directory that are scanned all the same.
    scanned_paths: &'static [&'static str],
}

const BANNED_DIRECTORIES: [BannedDirectory; 13] = [
    BannedDirectory {
        path: "usr/",
        scanned_paths: &["share/nginx", "src/app", "app"],
    },
    BannedDirectory {
        path: "lib/",
        scanned_paths: &[],
    },
    BannedDirectory {
        path: "share/",
        scanned_paths: &[],
    },
    BannedDirectory {
        path: "bin/",
        scanned_paths: &[],
    },
    BannedDirectory {
        path: "sbin/",
        scanned_paths: &[],
    },
    BannedDirectory {
        path: "node_modules/",
        scanned_paths: &[],
    },
    BannedDirectory {
        path: "include/",
        scanned_paths: &[],
    },
    BannedDirectory {
        path: "vendor/",
        scanned_paths: &[],
    },
    BannedDirectory {
        path: "texlive/",
        scanned_paths: &[],
    },
    BannedDirectory {
        path: "var/",
        scanned_paths: &["www", "src"],
    },
    BannedDirectory {
        path: "fonts/",
        scanned_paths: &[],
    },
    BannedDirectory {
        path: "npm/",
        scanned_paths: &[],
    },
    BannedDirectory {
        path: "site-packages/",
        scanned_paths: &[],
    },
];

/// Why an image archive cannot be scanned.
#[derive(Debug, thiserror::Error)]
enum DockerImageError {
    #[error("cannot read the image archive")]
    Archive(#[source] io::Error),
    #[error("the image archive holds no {0}")]
    MissingFile(String),
    #[error("cannot read the JSON in {name} of the image archive")]
    InvalidJson {
        name: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("the image archive holds a manifest without images")]
    EmptyManifest,
    #[error(
        "cannot read the layer {id}, which must be a tar archive, plain or compressed with gzip or zstd"
    )]
    Layer {
        id: String,
        #[source]
        source: io::Error,
    },
}

impl From<DockerImageError> for Error {
    fn from(error: DockerImageError) -> Self {
        Cause::Failed(Box::new(error)).into()
    }
}

/// An image in the manifest of the archive.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ManifestEntry {
    config: String,
    /// The names of the layers, oldest first. Docker writes `null` for an image
    /// without layers.
    layers: Option<Vec<String>>,
}

/// What a scan needs of the image config.
#[derive(Deserialize)]
struct ImageConfig {
    history: Vec<HistoryEntry>,
    rootfs: RootFs,
}

/// A build step of the image.
#[derive(Deserialize)]
struct HistoryEntry {
    #[serde(default)]
    created_by: String,
    /// Whether the step made no layer.
    #[serde(default)]
    empty_layer: bool,
}

#[derive(Deserialize)]
struct RootFs {
    /// The ids of the layers, oldest first.
    diff_ids: Vec<String>,
}

/// A Docker image in an archive of `docker save`.
pub struct DockerImage {
    archive: PathBuf,
    /// The image config, as indented JSON.
    config: String,
    /// The layers to scan, oldest first.
    layers: Vec<ImageLayer>,
}

/// A layer of an image.
struct ImageLayer {
    /// The digest of the uncompressed layer, such as `sha256:340e…`.
    id: String,
    /// The part of the archive that holds the layer.
    section: FileSection,
    /// Whether an earlier scan found the layer without secrets.
    already_scanned: bool,
}

/// A member of the archive.
enum Member {
    File(FileSection),
    /// A link to the member with this name.
    Link(PathBuf),
}

impl DockerImage {
    /// Reads the image config and the list of layers of the image in `archive`. Keeps
    /// the layers that a COPY or an ADD made, and those without a build command, since
    /// what made them is unknown. A layer that the image holds twice is kept once.
    pub fn open(archive: &Path) -> Result<Self, Error> {
        let members = members(archive).map_err(DockerImageError::Archive)?;
        let manifest: Vec<ManifestEntry> = read_json(&members, MANIFEST_NAME)?;
        let entry = manifest
            .into_iter()
            .next()
            .ok_or(DockerImageError::EmptyManifest)?;
        let config: Value = read_json(&members, &entry.config)?;
        let names = entry.layers.unwrap_or_default();
        let layers = if names.is_empty() {
            Vec::new()
        } else {
            let config = ImageConfig::deserialize(&config).map_err(|source| {
                DockerImageError::InvalidJson {
                    name: entry.config,
                    source,
                }
            })?;
            layers_to_scan(&names, config, &members)?
        };
        Ok(Self {
            archive: archive.to_path_buf(),
            config: to_ascii_json(&config, b"  "),
            layers,
        })
    }
}

/// Returns the layers of `config` to scan, each with the file of `names` that holds it.
fn layers_to_scan(
    names: &[String],
    config: ImageConfig,
    members: &HashMap<PathBuf, Member>,
) -> Result<Vec<ImageLayer>, DockerImageError> {
    let ImageConfig { history, rootfs } = config;
    let commands = history
        .into_iter()
        .filter(|step| !step.empty_layer)
        .map(|step| step.created_by);
    let mut layers = Vec::new();
    let mut seen_ids = HashSet::new();
    for ((name, command), id) in names.iter().zip(commands).zip(rootfs.diff_ids) {
        let is_scanned = command.is_empty() || SCANNED_COMMAND.is_match(&command);
        if !is_scanned || !seen_ids.insert(id.clone()) {
            continue;
        }
        layers.push(ImageLayer {
            id,
            section: find_file(members, name)?.clone(),
            already_scanned: false,
        });
    }
    Ok(layers)
}

/// Returns the files and links of `archive`, by name.
fn members(archive: &Path) -> io::Result<HashMap<PathBuf, Member>> {
    let mut members = HashMap::new();
    for entry in Archive::new(File::open(archive)?).entries_with_seek()? {
        let entry = entry?;
        let name = entry.path()?.into_owned();
        let link = entry.link_name()?;
        let member = match (entry.header().entry_type(), link) {
            (EntryType::Symlink, Some(target)) => {
                let directory = name.parent().unwrap_or(Path::new(""));
                Member::Link(lexical_clean(&directory.join(target)).into_owned())
            }
            (EntryType::Link, Some(target)) => Member::Link(target.into_owned()),
            (EntryType::Regular, _) => Member::File(FileSection {
                path: archive.to_path_buf(),
                offset: entry.raw_file_position(),
                size: entry.size(),
            }),
            _ => continue,
        };
        members.insert(name, member);
    }
    Ok(members)
}

/// Returns the file that `name` stands for among `members`, with links followed.
fn find_file<'members>(
    members: &'members HashMap<PathBuf, Member>,
    name: &str,
) -> Result<&'members FileSection, DockerImageError> {
    let mut member = members.get(Path::new(name));
    // Older versions of docker write a shared layer once and link to it.
    for _ in 0..MAX_LINKS {
        match member {
            Some(Member::File(section)) => return Ok(section),
            Some(Member::Link(target)) => member = members.get(target),
            None => break,
        }
    }
    Err(DockerImageError::MissingFile(name.to_string()))
}

/// Returns the content of the JSON file `name` among `members`.
fn read_json<T: for<'de> Deserialize<'de>>(
    members: &HashMap<PathBuf, Member>,
    name: &str,
) -> Result<T, DockerImageError> {
    let bytes = find_file(members, name)?
        .read()
        .map_err(DockerImageError::Archive)?;
    from_slice(&bytes).map_err(|source| DockerImageError::InvalidJson {
        name: name.to_string(),
        source,
    })
}

/// The scan of an image: its config, then the files of its layers. A layer that an
/// earlier scan found without secrets is announced and not read. A layer that cannot be
/// read is a scan failure, and the other layers are still scanned.
pub struct DockerScan {
    image: DockerImage,
    exclusions: Exclusions,
    /// Where the content that the archive holds in another form is written: a compressed
    /// layer and sparse files. The files of a layer replace those of the one before.
    temporary_directory: PathBuf,
    /// The size limit of the scanner for a document, in bytes.
    maximum_document_size: usize,
}

impl DockerScan {
    /// Returns the scan of `image` without the files that `exclusions` match and the
    /// layers of `layer_cache`. Compressed layers are decompressed one at a time in
    /// `temporary_directory`. Sparse files that the scanner would skip for its limit of
    /// `maximum_document_size` bytes are not written there.
    pub fn new(
        mut image: DockerImage,
        exclusions: Exclusions,
        layer_cache: &LayerCache,
        temporary_directory: &Path,
        maximum_document_size: usize,
    ) -> Self {
        for layer in &mut image.layers {
            layer.already_scanned = layer_cache.contains(&layer.id);
        }
        Self {
            image,
            exclusions,
            temporary_directory: temporary_directory.to_path_buf(),
            maximum_document_size,
        }
    }
}

/// What a scan reports about an image.
#[derive(Serialize)]
pub struct DockerMetadata {
    mode: &'static str,
}

impl ScanInput for DockerScan {
    type Metadata = DockerMetadata;

    const SCAN_TYPE: &'static str = "scan_docker_archive";

    fn metadata(&self) -> Self::Metadata {
        DockerMetadata { mode: "docker" }
    }

    fn report_id(&self) -> Option<String> {
        Some(self.image.archive.display().to_string())
    }

    fn total(&self) -> Option<usize> {
        None
    }

    fn scannables(self) -> impl Iterator<Item = Result<InputItem, Error>> {
        let Self {
            image,
            exclusions,
            temporary_directory,
            maximum_document_size,
        } = self;
        let config = Scannable::text(origin(CONFIG_NAME.to_string(), None), image.config);
        let layers = image.layers.into_iter().flat_map(move |layer| {
            match layer.items(&exclusions, &temporary_directory, maximum_document_size) {
                Ok(items) => items,
                Err(source) => {
                    let start = layer.start();
                    let origin = origin(layer.id.clone(), None);
                    let id = layer.id;
                    let error = DockerImageError::Layer { id, source }.into();
                    vec![start, InputItem::Failed { origin, error }]
                }
            }
        });
        once(InputItem::Scannable(config)).chain(layers).map(Ok)
    }
}

impl ImageLayer {
    /// Returns the item that announces the layer.
    fn start(&self) -> InputItem {
        InputItem::Layer(Layer {
            id: self.id.clone(),
            already_scanned: self.already_scanned,
        })
    }

    /// Returns the start of the layer and its files to scan, or nothing if it holds no
    /// file to scan. The files that are written to `temporary_directory` must stay
    /// unchanged until the items are read. Damage after the first file of the layer is
    /// the last item.
    fn items(
        &self,
        exclusions: &Exclusions,
        temporary_directory: &Path,
        maximum_document_size: usize,
    ) -> io::Result<Vec<InputItem>> {
        if self.already_scanned {
            return Ok(vec![self.start()]);
        }
        let tar = self.decompress_if_compressed(&temporary_directory.join("layer.tar"))?;
        let mut items = vec![self.start()];
        for (index, entry) in Archive::new(tar.open()?).entries_with_seek()?.enumerate() {
            let mut entry = match entry {
                Ok(entry) => entry,
                Err(error) if index > 0 && error.raw_os_error().is_none() => {
                    items.push(InputItem::Skipped(Skipped {
                        origin: origin(self.id.clone(), None),
                        reason: SkipReason::Damaged(error.to_string()),
                    }));
                    break;
                }
                Err(error) => return Err(error),
            };
            let entry_type = entry.header().entry_type();
            let is_sparse = entry_type == EntryType::GNUSparse;
            let is_file = is_sparse || entry_type.is_file() || entry_type.is_contiguous();
            let path = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            if !is_file || entry.size() == 0 || !is_scanned_path(&path, exclusions) {
                continue;
            }
            let origin = origin(format!("{}:/{path}", self.id), Some(report_path(&path)));
            let section = if is_sparse {
                expand_sparse(
                    &mut entry,
                    &temporary_directory.join(format!("sparse-{index}")),
                    maximum_document_size,
                )
            } else {
                Ok(FileSection {
                    path: tar.path.clone(),
                    offset: tar.offset + entry.raw_file_position(),
                    size: entry.size(),
                })
            };
            items.push(match section {
                Ok(section) => InputItem::Scannable(Scannable::file_section(origin, section)),
                Err(reason) => InputItem::Skipped(Skipped { origin, reason }),
            });
        }
        if items.len() == 1 {
            items.clear();
        }
        Ok(items)
    }

    /// Returns the tar archive of the layer: its part of the image archive, or
    /// `decompressed_layer` if the layer is compressed with gzip or zstd.
    fn decompress_if_compressed(&self, decompressed_layer: &Path) -> io::Result<FileSection> {
        let mut layer = self.section.open()?;
        let mut magic = Vec::new();
        layer
            .by_ref()
            .take(ZSTD_MAGIC.len() as u64)
            .read_to_end(&mut magic)?;
        layer.seek(SeekFrom::Start(0))?;
        let mut decoder: Box<dyn Read> = if magic.starts_with(&GZIP_MAGIC) {
            Box::new(MultiGzDecoder::new(layer))
        } else if magic == ZSTD_MAGIC {
            Box::new(ZstdDecoder::new(layer)?)
        } else {
            return Ok(self.section.clone());
        };
        let size = copy(&mut decoder, &mut File::create(decompressed_layer)?)?;
        Ok(FileSection {
            path: decompressed_layer.to_path_buf(),
            offset: 0,
            size,
        })
    }
}

/// Writes the content of the sparse file `entry`, holes included, to the file `path` and
/// returns it, or why it is skipped. A file that is too large for a document of
/// `maximum_document_size` bytes is not written.
fn expand_sparse(
    entry: &mut Entry<impl Read>,
    path: &Path,
    maximum_document_size: usize,
) -> Result<FileSection, SkipReason> {
    check_encoded_size(entry.size(), maximum_document_size)?;
    let size = File::create(path)
        .and_then(|mut file| copy(entry, &mut file))
        .map_err(|error| SkipReason::Unreadable(error.to_string()))?;
    Ok(FileSection {
        path: path.to_path_buf(),
        offset: 0,
        size,
    })
}

/// Returns the origin of a scannable of the image.
fn origin(name: String, path: Option<String>) -> Origin {
    Origin {
        name,
        path,
        on_disk: false,
        scan: ReportScan::Command,
        mode: None,
    }
}

/// Returns `path`, the name of a file in a layer, as an absolute path without empty and
/// `.` components.
fn report_path(path: &str) -> String {
    format!("/{}", path_segments(path).join("/"))
}

/// Whether the file `path` of a layer is scanned: it is not in a banned directory, not
/// excluded and not named as a binary file.
fn is_scanned_path(path: &str, exclusions: &Exclusions) -> bool {
    let relative = path.strip_prefix('/').unwrap_or(path);
    let is_banned = BANNED_DIRECTORIES.iter().any(|directory| {
        relative.strip_prefix(directory.path).is_some_and(|rest| {
            !directory
                .scanned_paths
                .iter()
                .any(|start| rest.starts_with(start))
        })
    });
    !is_banned && !exclusions.is_excluded(path) && !is_binary(Path::new(path))
}

#[cfg(test)]
mod tests {
    use std::fs::write;
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use serde_json::json;
    use tar::{Builder, Header};
    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;

    /// GIVEN the path of a file in a layer
    /// WHEN it is checked
    /// THEN it is left out in a banned top directory, unless it is one of its scanned
    /// paths.
    #[parameterized(
        banned = { "usr/lib/token.env", false },
        banned_absolute = { "/var/log/app.log", false },
        scanned_in_usr = { "usr/src/app/config.env", true },
        scanned_in_var = { "var/www/config.env", true },
        not_at_the_top = { "app/vendor/config.env", true },
        longer_name = { "library/config.env", true },
    )]
    fn banned_directories_are_left_out(path: &str, expected: bool) {
        let exclusions = Exclusions::new([]).expect("no pattern");

        assert_eq!(is_scanned_path(path, &exclusions), expected);
    }

    /// GIVEN an archive as older versions of docker write it, whose layer is a symbolic
    /// link to the layer of another directory
    /// WHEN the file of the layer is looked up
    /// THEN it is the file that the link names, and a loop of links gives no file.
    #[test]
    fn a_linked_layer_is_followed() {
        let section = FileSection {
            path: PathBuf::from("archive.tar"),
            offset: 512,
            size: 10,
        };
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("archive.tar");
        let mut builder = Builder::new(File::create(&path).expect("create"));
        let mut header = Header::new_gnu();
        header.set_size(section.size);
        builder
            .append_data(&mut header, "a/layer.tar", &[0u8; 10][..])
            .expect("append");
        for (name, target) in [("b/layer.tar", "../a/layer.tar"), ("c", "c")] {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Symlink);
            header.set_size(0);
            builder
                .append_link(&mut header, name, target)
                .expect("append");
        }
        builder.finish().expect("finish");

        let members = members(&path).expect("members");

        let found = find_file(&members, "b/layer.tar").expect("the layer");
        assert_eq!((found.offset, found.size), (section.offset, section.size));
        assert!(find_file(&members, "c").is_err());
    }

    /// Returns a tar archive of `files`. A name that ends with `.sparse` is an entry with
    /// 512 bytes of hole before the content.
    fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = Builder::new(Vec::new());
        for (name, content) in files {
            let mut header = Header::new_gnu();
            header.set_size(content.len() as u64);
            if name.ends_with(".sparse") {
                header.set_entry_type(EntryType::GNUSparse);
                let gnu = header.as_gnu_mut().expect("a GNU header");
                gnu.set_real_size(512 + content.len() as u64);
                gnu.sparse[0].set_offset(512);
                gnu.sparse[0].set_length(content.len() as u64);
            }
            builder
                .append_data(&mut header, name, *content)
                .expect("append");
        }
        builder.into_inner().expect("finish")
    }

    /// Returns `content` gzipped.
    fn gzip(content: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(content).expect("compress");
        encoder.finish().expect("compress")
    }

    /// Returns `content` compressed with zstd, in two frames.
    fn zstd(content: &[u8]) -> Vec<u8> {
        let (start, end) = content.split_at(content.len() / 2);
        [start, end]
            .map(|part| zstd::encode_all(part, 0).expect("compress"))
            .concat()
    }

    /// Returns `tar` with a wrong checksum in the header of its second file.
    fn damage(mut tar: Vec<u8>) -> Vec<u8> {
        tar[1024 + 148..1024 + 154].copy_from_slice(b"000001");
        tar
    }

    /// GIVEN an image without layers, or with a layer that is plain, gzipped, compressed
    /// with zstd, sparse, damaged after its first file, unreadable, or there twice
    /// WHEN its items are read
    /// THEN they are the config, then once the layer with its files, and the damage or
    /// the failure. A sparse file over the size limit is skipped before it is read.
    #[parameterized(
        no_layers = { &[], &[] },
        plain = { &[tar(&[("a", b"A"), ("b", b"B")])], &["layer", "/a=A", "/b=B"] },
        gzipped = { &[gzip(&tar(&[("a", b"A"), ("b", b"B")]))], &["layer", "/a=A", "/b=B"] },
        zstd_compressed = { &[zstd(&tar(&[("a", b"A"), ("b", b"B")]))], &["layer", "/a=A", "/b=B"] },
        truncated_zstd = { &[zstd(&tar(&[("a", b"A")]))[..40].to_vec()], &["layer", "failed"] },
        other_compression = { &[b"BZh91AY&SY".repeat(100)], &["layer", "failed"] },
        unreadable_then_plain = { &[vec![b'x'; 1024], tar(&[("a", b"A")])], &["layer", "failed", "layer", "/a=A"] },
        sparse = { &[tar(&[("a.sparse", b"A"), ("b", b"B")])], &["layer", "/a.sparse=A", "/b=B"] },
        large_sparse = { &[tar(&[("a.sparse", &[b'A'; 4096]), ("b", b"B")])], &["layer", "too large", "/b=B"] },
        damaged = { &[damage(tar(&[("a", b"A"), ("b", b"B")]))], &["layer", "/a=A", "damaged"] },
        twice = { &[tar(&[("a", b"A")]), tar(&[("a", b"A")])], &["layer", "/a=A"] },
        no_file_to_scan = { &[tar(&[("bin/a", b"A")])], &[] },
    )]
    fn the_layers_of_an_image_are_read(layers: &[Vec<u8>], expected: &[&str]) {
        let names: Vec<String> = (0..layers.len()).map(|n| format!("layer{n}")).collect();
        let manifest_layers = if names.is_empty() {
            Value::Null
        } else {
            json!(names)
        };
        let steps = vec![json!({"created_by": "COPY a /"}); layers.len()];
        // Layers with the same content have the same id.
        let ids: Vec<String> = layers
            .iter()
            .map(|layer| layers.iter().position(|other| other == layer))
            .map(|index| format!("sha256:{}", index.expect("a layer")))
            .collect();
        let config = json!({"history": steps, "rootfs": {"diff_ids": ids}}).to_string();
        let manifest = json!([{"Config": "config.json", "Layers": manifest_layers}]).to_string();
        let mut files: Vec<(&str, &[u8])> = vec![
            ("config.json", config.as_bytes()),
            (MANIFEST_NAME, manifest.as_bytes()),
        ];
        files.extend(
            names
                .iter()
                .map(String::as_str)
                .zip(layers.iter().map(Vec::as_slice)),
        );
        let directory = tempdir().expect("tempdir");
        let archive = directory.path().join("archive.tar");
        write(&archive, tar(&files)).expect("write");
        let image = DockerImage::open(&archive).expect("an image");
        let scan = DockerScan::new(
            image,
            Exclusions::new([]).expect("no pattern"),
            &LayerCache::load(directory.path(), "2.1"),
            directory.path(),
            1024,
        );

        let items: Vec<String> = scan
            .scannables()
            .skip(1)
            .map(|item| match item.expect("an item") {
                InputItem::Layer(_) => "layer".to_string(),
                InputItem::Scannable(scannable) => {
                    let document = scannable.read(1024).ok().expect("content");
                    let path = document.origin.path.expect("a path");
                    format!("{path}={}", document.content.trim_start_matches('\0'))
                }
                InputItem::Skipped(Skipped {
                    reason: SkipReason::Damaged(_),
                    ..
                }) => "damaged".to_string(),
                InputItem::Skipped(Skipped {
                    reason: SkipReason::TooLarge { limit: 1024 },
                    ..
                }) => "too large".to_string(),
                InputItem::Failed { .. } => "failed".to_string(),
                _ => panic!("a layer, a file, a skipped file or a failure"),
            })
            .collect();

        assert_eq!(items, expected);
    }
}
