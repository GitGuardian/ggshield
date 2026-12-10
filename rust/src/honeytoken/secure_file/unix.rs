use std::collections::hash_map::RandomState;
use std::ffi::{CString, c_int};
use std::fs::{File, OpenOptions, Permissions};
use std::hash::BuildHasher;
use std::io::{Error as IoError, ErrorKind, Read, Result as IoResult, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};

use gg_fs::create_dir_all;
use gg_machine_info::User;

use super::{MAX_FILE_SIZE, Ownership};
use crate::honeytoken::PlacementError;

/// How many names a temporary file tries before the write fails.
const TEMP_FILE_ATTEMPTS: usize = 8;

/// A locked placement directory, opened without following a symbolic link.
#[derive(Debug)]
pub struct PlacementDir {
    dir: File,
    path: PathBuf,
}

impl PlacementDir {
    /// Opens and locks the directory at `path`, or returns `None` if it does not
    /// exist. A symbolic link or another kind of file at `path` is an error.
    pub fn open(path: &Path) -> Result<Option<Self>, PlacementError> {
        match open_locked(path) {
            Ok(dir) => Ok(Some(Self {
                dir,
                path: path.to_owned(),
            })),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(not_a_directory(path, &error)),
        }
    }

    /// Opens and locks the directory at `path`, and creates it, and its missing
    /// parents, with mode 0700 if it does not exist. A symbolic link or another
    /// kind of file at `path` is an error.
    pub fn create(path: &Path) -> Result<Self, PlacementError> {
        if let Some(dir) = Self::open(path)? {
            return Ok(dir);
        }
        create_dir_all(path)?;
        let dir = open_locked(path).map_err(|error| not_a_directory(path, &error))?;
        Ok(Self {
            dir,
            path: path.to_owned(),
        })
    }

    /// Returns the path of the file `name` of the directory.
    pub fn file_path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// Returns the content of the file `name`, empty if it does not exist. A
    /// symbolic link, a file that is not regular, a file with several hard links,
    /// a file larger than 8 MiB and a file that is not UTF-8 are errors.
    pub fn read(&self, name: &str) -> Result<String, PlacementError> {
        // Non-blocking, so that a FIFO put in place of the file cannot block the run.
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let fd = match self.open_at(name, flags, 0) {
            Ok(fd) => fd,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(String::new()),
            Err(error) => {
                return Err(self.unsafe_file(
                    name,
                    format!("cannot open it without following a symbolic link: {error}"),
                ));
            }
        };
        let file = File::from(fd);
        let metadata = file
            .metadata()
            .map_err(|source| self.io_error("read", name, source))?;
        if !metadata.is_file() {
            return Err(self.unsafe_file(name, "not a regular file".to_owned()));
        }
        if metadata.nlink() != 1 {
            return Err(self.unsafe_file(name, format!("it has {} hard links", metadata.nlink())));
        }
        if metadata.len() > MAX_FILE_SIZE {
            return Err(self.unsafe_file(
                name,
                format!(
                    "file is {} bytes, larger than the {MAX_FILE_SIZE} byte limit for a \
                     credentials/kubeconfig file",
                    metadata.len()
                ),
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_FILE_SIZE)
            .read_to_end(&mut bytes)
            .map_err(|source| self.io_error("read", name, source))?;
        String::from_utf8(bytes)
            .map_err(|_| self.unsafe_file(name, "not a UTF-8 text file".to_owned()))
    }

    /// Replaces the file `name` with `content`, atomically. An existing file keeps
    /// its mode, a new one gets mode 0600. With `owner`, the file is handed to
    /// that user before it replaces the old one.
    pub fn write(
        &self,
        name: &str,
        content: &str,
        owner: Option<Ownership>,
    ) -> Result<(), PlacementError> {
        let mode = match self.mode_of(name) {
            Ok(mode) => mode,
            Err(error) if error.kind() == ErrorKind::NotFound => 0o600,
            Err(source) => return Err(self.io_error("write", name, source)),
        };
        let (temp_name, file) = self.create_temp_file(name)?;
        let result = self.publish(&temp_name, name, file, content, mode, owner);
        if result.is_err() {
            let _ = self.unlink_at(&temp_name);
        }
        result.map_err(|source| self.io_error("write", name, source))?;
        // The rename is already done. Some filesystems refuse to flush a directory.
        let _ = self.dir.sync_all();
        Ok(())
    }

    /// Removes the file `name`. A missing file is not an error.
    pub fn remove(&self, name: &str) -> Result<(), PlacementError> {
        match self.unlink_at(name) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                Err(self.io_error("remove", name, error))
            }
            _ => Ok(()),
        }
    }

    /// Sets the mode of the directory to 0700 and, with `owner`, hands it to that
    /// user.
    pub fn make_private(&self, owner: Option<Ownership>) -> Result<(), PlacementError> {
        // A directory whose mode cannot be changed is left as it is, as in Python.
        let _ = self.dir.set_permissions(Permissions::from_mode(0o700));
        let Some(owner) = owner else {
            return Ok(());
        };
        self.chown(&self.dir, owner)
            .map_err(|source| PlacementError::Io {
                action: "hand back",
                path: self.path.clone(),
                source,
            })
    }

    /// Writes `content` to the temporary file `temp_name`, hands it to `owner`,
    /// renames it to `name` and sets `mode`.
    fn publish(
        &self,
        temp_name: &str,
        name: &str,
        mut file: File,
        content: &str,
        mode: u32,
        owner: Option<Ownership>,
    ) -> IoResult<()> {
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        if let Some(owner) = owner {
            self.chown(&file, owner)?;
        }
        let temp_name = c_string(temp_name)?;
        let name = c_string(name)?;
        let dir = self.dir.as_raw_fd();
        // SAFETY: both names are NUL-terminated and the descriptor is open.
        os_result(unsafe { libc::renameat(dir, temp_name.as_ptr(), dir, name.as_ptr()) })?;
        // The mode is set through the descriptor still held, so that it cannot
        // reach another file put in place of the new one.
        file.set_permissions(Permissions::from_mode(mode))
    }

    /// Creates a temporary file next to `name`, with mode 0600.
    fn create_temp_file(&self, name: &str) -> Result<(String, File), PlacementError> {
        let flags =
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mut last_error = IoError::from(ErrorKind::AlreadyExists);
        for _ in 0..TEMP_FILE_ATTEMPTS {
            let candidate = format!(".plant.{:016x}.tmp", RandomState::new().hash_one(name));
            match self.open_at(&candidate, flags, 0o600) {
                Ok(fd) => return Ok((candidate, File::from(fd))),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => last_error = error,
                Err(error) => {
                    last_error = error;
                    break;
                }
            }
        }
        Err(self.io_error("create a temporary file for", name, last_error))
    }

    /// Hands `file` to `owner`, with the primary group of the user.
    fn chown(&self, file: &impl AsFd, owner: Ownership) -> IoResult<()> {
        let uid = match owner.uid {
            Some(uid) => uid,
            None => self.dir.metadata()?.uid(),
        };
        let gid = User::from_uid(uid).and_then(|user| user.gid).unwrap_or(uid);
        fchown(file, Some(uid), Some(gid))
    }

    /// Returns the permission bits of the file `name`, without following a
    /// symbolic link.
    fn mode_of(&self, name: &str) -> IoResult<u32> {
        let name = c_string(name)?;
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the name is NUL-terminated, `stat` is large enough for the result
        // and the descriptor is open.
        os_result(unsafe {
            libc::fstatat(
                self.dir.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })?;
        // SAFETY: `fstatat` succeeded, so it filled `stat`.
        let mode = unsafe { stat.assume_init() }.st_mode;
        // `st_mode` is a `u16` on macOS but already a `u32` on Linux.
        #[allow(clippy::useless_conversion)]
        let mode: u32 = mode.into();
        Ok(Permissions::from_mode(mode).mode() & 0o7777)
    }

    /// Opens the file `name` of the directory.
    fn open_at(&self, name: &str, flags: c_int, mode: libc::c_uint) -> IoResult<OwnedFd> {
        let name = c_string(name)?;
        // SAFETY: the name is NUL-terminated and the descriptor is open.
        let fd =
            os_result(unsafe { libc::openat(self.dir.as_raw_fd(), name.as_ptr(), flags, mode) })?;
        // SAFETY: `openat` returned a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Removes the file `name` of the directory.
    fn unlink_at(&self, name: &str) -> IoResult<()> {
        let name = c_string(name)?;
        // SAFETY: the name is NUL-terminated and the descriptor is open.
        os_result(unsafe { libc::unlinkat(self.dir.as_raw_fd(), name.as_ptr(), 0) }).map(|_| ())
    }

    fn unsafe_file(&self, name: &str, reason: String) -> PlacementError {
        PlacementError::UnsafeFile {
            path: self.file_path(name),
            reason,
        }
    }

    fn io_error(&self, action: &'static str, name: &str, source: IoError) -> PlacementError {
        PlacementError::Io {
            action,
            path: self.file_path(name),
            source,
        }
    }
}

/// Opens the directory at `path` without following a symbolic link, and locks it.
fn open_locked(path: &Path) -> IoResult<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    dir.lock()?;
    Ok(dir)
}

fn not_a_directory(path: &Path, error: &IoError) -> PlacementError {
    PlacementError::UnsafeFile {
        path: path.to_owned(),
        reason: format!("not a real directory (symlink?): {error}"),
    }
}

fn c_string(name: &str) -> IoResult<CString> {
    CString::new(name).map_err(|_| IoError::from(ErrorKind::InvalidInput))
}

/// Returns the error of the last system call if its `result` is -1.
fn os_result(result: c_int) -> IoResult<c_int> {
    if result == -1 {
        Err(IoError::last_os_error())
    } else {
        Ok(result)
    }
}
