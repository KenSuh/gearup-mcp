//! 폴더를 링크 없이 하나씩 열고, 그 핸들을 기준으로만 파일을 읽고 쓴다.
//!
//! A path that was checked and is then opened by name can lead somewhere else by then. So every
//! folder on the way is opened without following a link and stays open. Files are reached through
//! the handle of their folder: `/proc/self/fd` on Linux and `/.vol` on macOS stand in for `openat`,
//! which safe Rust does not have. On Windows an open folder cannot be renamed or replaced. Where no
//! such way exists, the names are compared with the handles again after each step.
use std::{
    ffi::OsStr,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, ErrorKind},
    path::{Component, Path, PathBuf},
};
use tempfile::NamedTempFile;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Fault {
    /// A link is in the path, or something took the place of a folder that was already checked.
    Link,
    Missing,
    /// A folder or device where a file has to be, or the other way round.
    WrongKind,
    Failed,
}

type Checked<T> = Result<T, Fault>;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod flags {
    pub const NO_FOLLOW: i32 = if cfg!(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )) {
        0o100_000
    } else {
        0o400_000
    };
    pub const NO_BLOCK: i32 = 0o4_000;
    /// O_PATH, which like a lookup needs no permission to list the folder.
    pub const SEARCH: i32 = 0o10_000_000;
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
mod flags {
    pub const NO_FOLLOW: i32 = 0x100;
    pub const NO_BLOCK: i32 = 0x4;
    /// O_SEARCH, which like a lookup needs no permission to list the folder.
    pub const SEARCH: i32 = if cfg!(target_os = "macos") {
        0x4010_0000
    } else {
        0
    };
}

#[cfg(unix)]
fn open_folder(place: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(flags::SEARCH | flags::NO_FOLLOW)
        .open(place)
}

/// Opening a pipe that took the place of the file must not block.
#[cfg(unix)]
fn open_regular(place: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(flags::NO_FOLLOW | flags::NO_BLOCK)
        .open(place)
}

#[cfg(windows)]
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// FILE_SHARE_READ and FILE_SHARE_WRITE. Without FILE_SHARE_DELETE nobody can rename what is open.
#[cfg(windows)]
const SHARE_KEEP: u32 = 0x3;

#[cfg(windows)]
fn open_folder(place: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const READ_ATTRIBUTES: u32 = 0x80;
    let mut options = OpenOptions::new();
    options.custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT);
    options
        .read(true)
        .share_mode(SHARE_KEEP)
        .open(place)
        // A folder that this user may not list. One below it that is open still keeps its name.
        .or_else(|_| {
            options
                .access_mode(READ_ATTRIBUTES)
                .share_mode(0x7)
                .open(place)
        })
}

#[cfg(windows)]
fn open_regular(place: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    let held = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_KEEP)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(place)?;
    if !held.metadata()?.is_file() {
        return Ok(held);
    }
    // Opened again without the flag, so files that a cloud folder fetches on demand can be read.
    File::open(place)
}

#[cfg(unix)]
fn same(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// The open handles already keep the names as they are.
#[cfg(not(unix))]
fn same(_: &Metadata, _: &Metadata) -> bool {
    true
}

/// A path that leads to the folder behind `handle`, whatever its name leads to by now.
fn through(handle: &File) -> Option<PathBuf> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let path = {
        use std::os::fd::AsRawFd;
        PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()))
    };
    #[cfg(target_os = "macos")]
    let path = {
        use std::os::unix::fs::MetadataExt;
        let meta = handle.metadata().ok()?;
        PathBuf::from(format!("/.vol/{}/{}", meta.dev(), meta.ino()))
    };
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    let path = PathBuf::new();
    let found = fs::metadata(&path).ok()?;
    same(&found, &handle.metadata().ok()?).then_some(path)
}

/// What is at `place`. A link is refused and never followed.
fn look(place: &Path) -> Checked<Metadata> {
    match fs::symlink_metadata(place) {
        Ok(meta) if meta.is_symlink() => Err(Fault::Link),
        Ok(meta) => Ok(meta),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Err(Fault::Missing)
        }
        Err(_) => Err(Fault::Failed),
    }
}

/// Why something that was just seen at `place` cannot be opened.
fn refused(place: &Path) -> Fault {
    look(place).err().unwrap_or(Fault::Failed)
}

struct Step {
    handle: File,
    /// Leads to the folder through its handle, or is its plain path where there is no such way.
    reach: PathBuf,
}

/// An open folder, with every folder above it. None of them was reached through a link.
pub(crate) struct Folder {
    path: PathBuf,
    /// From the root down to this folder, one for each part of `path`.
    steps: Vec<Step>,
}

impl Folder {
    pub(crate) fn open(path: &Path) -> Checked<Self> {
        Self::walk(path, false)
    }

    /// Like `open`, and creates the folders that are missing.
    pub(crate) fn create(path: &Path) -> Checked<Self> {
        Self::walk(path, true)
    }

    fn walk(path: &Path, create: bool) -> Checked<Self> {
        if !path.is_absolute() {
            return Err(Fault::Failed);
        }
        let root = |part: &Component| matches!(part, Component::Prefix(_) | Component::RootDir);
        let mut folder = Self {
            path: path.components().take_while(root).collect(),
            steps: vec![],
        };
        folder.hold(&folder.path.clone())?;
        for part in path.components().skip_while(root) {
            match part {
                Component::Normal(name) => folder.enter(name, create)?,
                // Without links on the way, this is the folder that holds the current one.
                Component::ParentDir if folder.steps.len() > 1 => {
                    folder.steps.pop();
                    folder.path.pop();
                }
                _ => {}
            }
        }
        Ok(folder)
    }

    fn enter(&mut self, name: &OsStr, create: bool) -> Checked<()> {
        let place = self.place(name);
        let mut found = look(&place);
        if create && matches!(found, Err(Fault::Missing)) {
            match fs::create_dir(&place) {
                Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(Fault::Failed),
                _ => found = look(&place),
            }
        }
        if !found?.is_dir() {
            return Err(Fault::WrongKind);
        }
        self.path.push(name);
        self.hold(&place)
    }

    fn hold(&mut self, place: &Path) -> Checked<()> {
        let handle = open_folder(place).map_err(|_| refused(place))?;
        if !handle.metadata().map_err(|_| Fault::Failed)?.is_dir() {
            return Err(Fault::Link);
        }
        let reach = through(&handle).unwrap_or_else(|| self.path.clone());
        self.steps.push(Step { handle, reach });
        Ok(())
    }

    fn reach(&self) -> &Path {
        self.steps.last().map_or(&self.path, |step| &step.reach)
    }

    /// Where `name` is in this folder, for the calls below.
    fn place(&self, name: &OsStr) -> PathBuf {
        self.reach().join(name)
    }

    /// The path as a person would write it.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the path still names the folders that are open.
    fn unmoved(&self) -> Checked<()> {
        for (path, step) in self.path.ancestors().zip(self.steps.iter().rev()) {
            let held = step.handle.metadata().map_err(|_| Fault::Failed)?;
            if !look(path).is_ok_and(|found| same(&found, &held)) {
                return Err(Fault::Link);
            }
        }
        Ok(())
    }

    /// Opens a regular file in this folder. Only the handle that comes back may be read.
    pub(crate) fn open_file(&self, name: &OsStr) -> Checked<File> {
        let place = self.place(name);
        if !look(&place)?.is_file() {
            return Err(Fault::WrongKind);
        }
        let file = open_regular(&place).map_err(|_| refused(&place))?;
        let opened = file.metadata().map_err(|_| Fault::Failed)?;
        if !opened.is_file() {
            return Err(Fault::Link);
        }
        self.unmoved()?;
        // Opened by its plain path, so the folder may have been another one just for that moment.
        if self.reach() == self.path && !same(&look(&place)?, &opened) {
            return Err(Fault::Link);
        }
        Ok(file)
    }

    /// Whether a file may be saved as `name`: nothing or a regular file is there.
    pub(crate) fn accepts(&self, name: &OsStr) -> Checked<()> {
        match look(&self.place(name)) {
            Ok(meta) if !meta.is_file() => Err(Fault::WrongKind),
            Ok(_) | Err(Fault::Missing) => Ok(()),
            Err(fault) => Err(fault),
        }
    }

    /// A new file in this folder. Dropping it deletes it, for which the folder has to be open still.
    pub(crate) fn temporary(&self) -> Checked<NamedTempFile> {
        let file = NamedTempFile::new_in(self.reach()).map_err(|_| Fault::Failed)?;
        self.unmoved()?;
        Ok(file)
    }

    /// Gives a file from `temporary` its name. The rename replaces a link and does not follow it.
    pub(crate) fn persist(&self, file: NamedTempFile, name: &OsStr) -> Checked<()> {
        self.unmoved()?;
        file.persist(self.place(name)).map_err(|_| Fault::Failed)?;
        Ok(())
    }
}

/// Opens the regular file at an absolute path without following any link in it.
pub(crate) fn open_file(path: &Path) -> Checked<File> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Fault::WrongKind);
    };
    Folder::open(parent)?.open_file(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn text(mut file: File) -> String {
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        text
    }

    #[test]
    fn folders_are_created_and_files_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let deep = base.join("a/b");
        assert_eq!(Folder::open(&deep).err(), Some(Fault::Missing));
        let folder = Folder::create(&deep).unwrap();
        assert_eq!(folder.path(), deep);
        let name = OsStr::new("file");
        for content in ["one", "two"] {
            let mut file = folder.temporary().unwrap();
            file.write_all(content.as_bytes()).unwrap();
            folder.persist(file, name).unwrap();
            assert_eq!(text(folder.open_file(name).unwrap()), content);
        }
        drop(folder.temporary().unwrap());
        assert_eq!(fs::read_dir(&deep).unwrap().count(), 1);
        assert_eq!(text(open_file(&base.join("a/../a/b/file")).unwrap()), "two");
        assert_eq!(open_file(&deep).err(), Some(Fault::WrongKind));
        assert_eq!(folder.accepts(OsStr::new("new")), Ok(()));
        let parent = Folder::open(&base.join("a")).unwrap();
        assert_eq!(parent.accepts(OsStr::new("b")), Err(Fault::WrongKind));
        let below = Folder::create(&deep.join("file/below"));
        assert_eq!(below.err(), Some(Fault::WrongKind));
        assert_eq!(Folder::open(Path::new("a")).err(), Some(Fault::Failed));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_anywhere_in_the_path_is_refused() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        fs::create_dir_all(base.join("real/inner")).unwrap();
        fs::write(base.join("real/inner/file"), "").unwrap();
        symlink("real", base.join("parent")).unwrap();
        symlink("inner", base.join("real/near")).unwrap();
        symlink("file", base.join("real/inner/leaf")).unwrap();
        symlink("nothing", base.join("dangling")).unwrap();
        for path in [
            "parent/inner/file",
            "real/near/file",
            "real/inner/leaf",
            "dangling",
            "dangling/file",
            // Leaving a linked folder again does not make it fine.
            "parent/../real/inner/file",
        ] {
            assert_eq!(
                open_file(&base.join(path)).err(),
                Some(Fault::Link),
                "{path}"
            );
        }
        for path in ["parent/new", "real/near", "dangling/new"] {
            let created = Folder::create(&base.join(path));
            assert_eq!(created.err(), Some(Fault::Link), "{path}");
        }
        assert!(!base.join("nothing").exists() && !base.join("real/new").exists());
        let inner = Folder::open(&base.join("real/inner")).unwrap();
        assert_eq!(inner.accepts(OsStr::new("leaf")), Err(Fault::Link));
    }

    /// The gap between check and use: a link takes the place of a folder that is already open.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_is_replaced_after_the_check_is_never_used() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        for (folder, content) in [("above/work", "mine"), ("victim/work", "secret")] {
            fs::create_dir_all(base.join(folder)).unwrap();
            fs::write(base.join(folder).join("file"), content).unwrap();
        }
        let name = OsStr::new("file");
        let folder = Folder::open(&base.join("above/work")).unwrap();
        let mut file = folder.temporary().unwrap();
        file.write_all(b"new").unwrap();
        fs::rename(base.join("above"), base.join("moved")).unwrap();
        symlink("victim", base.join("above")).unwrap();

        assert_eq!(folder.open_file(name).err(), Some(Fault::Link));
        assert_eq!(folder.temporary().err(), Some(Fault::Link));
        assert_eq!(folder.persist(file, name), Err(Fault::Link));
        let read = |path: &str| fs::read_to_string(base.join(path)).unwrap();
        assert_eq!(read("victim/work/file"), "secret");
        assert_eq!(read("moved/work/file"), "mine");
        for folder in ["victim/work", "moved/work"] {
            assert_eq!(fs::read_dir(base.join(folder)).unwrap().count(), 1);
        }
    }

    /// Even in the moment after the last check, the handle and not the name decides.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn files_are_reached_through_the_handle_of_their_folder() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        fs::create_dir(base.join("work")).unwrap();
        fs::write(base.join("work/file"), "mine").unwrap();
        let folder = Folder::open(&base.join("work")).unwrap();
        assert_ne!(folder.reach(), folder.path());
        fs::rename(base.join("work"), base.join("moved")).unwrap();
        fs::create_dir(base.join("work")).unwrap();
        fs::write(base.join("work/file"), "other").unwrap();
        let place = folder.place(OsStr::new("file"));
        assert_eq!(text(open_regular(&place).unwrap()), "mine");
        let file = NamedTempFile::new_in(folder.reach()).unwrap();
        file.persist(folder.place(OsStr::new("new"))).unwrap();
        assert!(base.join("moved/new").exists() && !base.join("work/new").exists());
    }

    /// As in a home folder of a shared computer, which others may pass but not list.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_listed_can_be_passed() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        fs::create_dir_all(base.join("closed/open")).unwrap();
        fs::write(base.join("closed/open/file"), "text").unwrap();
        let mode =
            |mode| fs::set_permissions(base.join("closed"), fs::Permissions::from_mode(mode));
        mode(0o311).unwrap();
        let file = open_file(&base.join("closed/open/file"));
        mode(0o755).unwrap();
        assert_eq!(text(file.unwrap()), "text");
    }
}
