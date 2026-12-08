use std::fs::{remove_file, symlink_metadata};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use gg_fs::{ReadOptions, create_dir_all, read_to_string_with, write};

use super::{MAX_FILE_SIZE, Ownership};
use crate::honeytoken::PlacementError;

/// A placement directory. Windows has no handle-based file operations in the
/// standard library, so each operation checks the path for symbolic links.
#[derive(Debug)]
pub struct PlacementDir {
    path: PathBuf,
}

impl PlacementDir {
    /// Opens the directory at `path`, or returns `None` if it does not exist. A
    /// symbolic link at `path` is an error.
    pub fn open(path: &Path) -> Result<Option<Self>, PlacementError> {
        match symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                Err(PlacementError::UnsafeFile {
                    path: path.to_owned(),
                    reason: "not a real directory (symlink?)".to_owned(),
                })
            }
            Ok(_) => Ok(Some(Self {
                path: path.to_owned(),
            })),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(source) => Err(PlacementError::Io {
                action: "open",
                path: path.to_owned(),
                source,
            }),
        }
    }

    /// Opens the directory at `path`, and creates it if it does not exist. A
    /// symbolic link at `path` is an error.
    pub fn create(path: &Path) -> Result<Self, PlacementError> {
        if let Some(dir) = Self::open(path)? {
            return Ok(dir);
        }
        create_dir_all(path)?;
        Ok(Self {
            path: path.to_owned(),
        })
    }

    /// Returns the path of the file `name` of the directory.
    pub fn file_path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// Returns the content of the file `name`, empty if it does not exist, with
    /// LF line endings. A symbolic link, a file larger than 8 MiB and a file that
    /// is not UTF-8 are errors.
    pub fn read(&self, name: &str) -> Result<String, PlacementError> {
        let path = self.file_path(name);
        if symlink_metadata(&path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            return Err(PlacementError::UnsafeFile {
                path,
                reason: "it is a symbolic link".to_owned(),
            });
        }
        let options = ReadOptions {
            cap: MAX_FILE_SIZE,
            ..ReadOptions::default()
        };
        match read_to_string_with(&path, &options) {
            Ok(content) => Ok(content.replace("\r\n", "\n")),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(String::new()),
            Err(error) => Err(error.into()),
        }
    }

    /// Replaces the file `name` with `content`, atomically, with CRLF line endings
    /// as Python writes text files on Windows. An existing file keeps its mode.
    /// Ownership does not apply on Windows.
    pub fn write(
        &self,
        name: &str,
        content: &str,
        _owner: Option<Ownership>,
    ) -> Result<(), PlacementError> {
        write(self.file_path(name), content.replace('\n', "\r\n"))?;
        Ok(())
    }

    /// Removes the file `name`. A missing file is not an error.
    pub fn remove(&self, name: &str) -> Result<(), PlacementError> {
        match remove_file(self.file_path(name)) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(PlacementError::Io {
                action: "remove",
                path: self.file_path(name),
                source: error,
            }),
            _ => Ok(()),
        }
    }

    /// Does nothing: directory modes and ownership do not apply on Windows.
    pub fn make_private(&self, _owner: Option<Ownership>) -> Result<(), PlacementError> {
        Ok(())
    }
}
