//! 폴더를 링크 없이 하나씩 열고, 그 핸들을 기준으로만 파일을 읽고 쓴다.
//!
//! A path that was checked and is then opened by name can lead somewhere else by then. So every
//! folder on the way is opened without following a link and stays open. Files are reached through
//! the handle of their folder: `/proc/self/fd` on Linux and `/.vol` on macOS stand in for `openat`,
//! which safe Rust does not have. On Windows an open folder cannot be renamed or replaced, so its
//! name is as good. Where no such way exists, the folder is refused and its plain path is not used.
use std::{
    ffi::OsStr,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, ErrorKind},
    ops::{Deref, DerefMut},
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tempfile::NamedTempFile;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Fault {
    /// A link is in the path, or something took the place of a folder that was already checked.
    Link,
    Missing,
    /// A folder or device where a file has to be, or the other way round.
    WrongKind,
    /// The system has no way to reach the folder that does not depend on its name.
    Unanchored,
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

/// How files and folders are held on Windows. Tests check this on every system.
#[cfg(any(windows, test))]
mod hold {
    /// FILE_SHARE_READ and FILE_SHARE_WRITE. Without FILE_SHARE_DELETE nobody can rename or delete
    /// what is open.
    pub const SHARE: u32 = 0x1 | 0x2;
    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const TRAVERSE: u32 = 0x20;
    const READ_ATTRIBUTES: u32 = 0x80;
    /// The second one is for a folder that this user may pass but not list. Windows ignores the
    /// share mode of a handle that may only read attributes, so that alone would hold nothing.
    pub const FOLDER_ACCESS: [u32; 2] = [GENERIC_READ, TRAVERSE | READ_ATTRIBUTES];
}

#[cfg(windows)]
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[cfg(windows)]
fn open_folder(place: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let open = |access| {
        OpenOptions::new()
            .access_mode(access)
            .share_mode(hold::SHARE)
            .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
            .open(place)
    };
    let [list, pass] = hold::FOLDER_ACCESS;
    open(list).or_else(|_| open(pass))
}

#[cfg(windows)]
fn open_regular(place: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    let held = OpenOptions::new()
        .read(true)
        .share_mode(hold::SHARE)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(place)?;
    let meta = held.metadata()?;
    if !meta.is_file() {
        return Ok(held);
    }
    // Opened again without the flag, so files that a cloud folder fetches on demand can be read.
    let file = File::open(place)?;
    if !same(&identify(&meta, place), &identify(&file.metadata()?, place)) {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(file)
}

/// What tells one file or folder from another: its device and inode.
#[cfg(unix)]
type Identity = (u64, u64);

#[cfg(unix)]
fn identify(meta: &Metadata, _: &Path) -> Option<Identity> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

/// What tells one file or folder from another on Windows, as stable Rust does not show the file
/// index: the real path, whether it is a folder, and the time of its creation in units of 100 ns.
#[cfg(any(windows, test))]
type Traits = (PathBuf, bool, u64);
#[cfg(windows)]
type Identity = Traits;

/// `meta` is of what was found at `place`. The real path shows a link that took the place of any
/// folder above it.
#[cfg(windows)]
fn identify(meta: &Metadata, place: &Path) -> Option<Identity> {
    use std::os::windows::fs::MetadataExt;
    let real = fs::canonicalize(place).ok()?;
    Some((real, meta.is_dir(), meta.creation_time()))
}

/// Whether both are known and equal. What the system does not tell is never the same.
fn same<T: PartialEq>(a: &Option<T>, b: &Option<T>) -> bool {
    a.is_some() && a == b
}

/// Finds a path that leads to the folder behind a handle, whatever its name leads to by now. The
/// path is the one it was opened with. `None` means that there is no such way.
type Anchor = fn(&File, &Path) -> Option<PathBuf>;

/// The handle keeps the name as it is, so the path stays right once it is known to lead there.
#[cfg(windows)]
fn anchor(handle: &File, place: &Path) -> Option<PathBuf> {
    let named = identify(&look(place).ok()?, place);
    let held = identify(&handle.metadata().ok()?, place);
    same(&named, &held).then(|| place.to_owned())
}

#[cfg(unix)]
fn anchor(handle: &File, _: &Path) -> Option<PathBuf> {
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
    let found = identify(&fs::metadata(&path).ok()?, &path);
    same(&found, &identify(&handle.metadata().ok()?, &path)).then_some(path)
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

#[derive(Debug)]
struct Step {
    _handle: File,
    identity: Option<Identity>,
    /// Leads to the folder as long as the handle is open.
    reach: PathBuf,
}

/// An open folder, with every folder above it. None of them was reached through a link.
pub(crate) struct Folder {
    path: PathBuf,
    /// From the root down to this folder, one for each part of `path`.
    steps: Vec<Arc<Step>>,
    anchor: Anchor,
}

/// A new file that is deleted when dropped, unless it got its name. It is reached through the
/// handle of its folder, so it keeps that open. Fields are dropped in this order: the file goes
/// first, while its path still leads somewhere.
#[derive(Debug)]
pub(crate) struct Temporary {
    file: NamedTempFile,
    _folder: Arc<Step>,
}

impl Deref for Temporary {
    type Target = NamedTempFile;

    fn deref(&self) -> &NamedTempFile {
        &self.file
    }
}

impl DerefMut for Temporary {
    fn deref_mut(&mut self) -> &mut NamedTempFile {
        &mut self.file
    }
}

impl Folder {
    pub(crate) fn open(path: &Path) -> Checked<Self> {
        Self::walk(path, false, anchor)
    }

    /// Like `open`, and creates the folders that are missing.
    pub(crate) fn create(path: &Path) -> Checked<Self> {
        Self::walk(path, true, anchor)
    }

    fn walk(path: &Path, create: bool, anchor: Anchor) -> Checked<Self> {
        if !path.is_absolute() {
            return Err(Fault::Failed);
        }
        let root = |part: &Component| matches!(part, Component::Prefix(_) | Component::RootDir);
        let mut folder = Self {
            path: path.components().take_while(root).collect(),
            steps: vec![],
            anchor,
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
        let place = self.place(name)?;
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
        let meta = handle.metadata().map_err(|_| Fault::Failed)?;
        if !meta.is_dir() {
            return Err(Fault::Link);
        }
        // Without an anchor nothing in this folder may be looked up, created or renamed.
        let reach = (self.anchor)(&handle, place).ok_or(Fault::Unanchored)?;
        self.steps.push(Arc::new(Step {
            identity: identify(&meta, place),
            _handle: handle,
            reach,
        }));
        Ok(())
    }

    fn last(&self) -> Checked<&Arc<Step>> {
        self.steps.last().ok_or(Fault::Unanchored)
    }

    fn reach(&self) -> Checked<&Path> {
        Ok(&self.last()?.reach)
    }

    /// Where `name` is in this folder, for the calls below.
    fn place(&self, name: &OsStr) -> Checked<PathBuf> {
        Ok(self.reach()?.join(name))
    }

    /// The path as a person would write it.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the path still names the folders that are open.
    fn unmoved(&self) -> Checked<()> {
        for (path, step) in self.path.ancestors().zip(self.steps.iter().rev()) {
            if !look(path).is_ok_and(|found| same(&identify(&found, path), &step.identity)) {
                return Err(Fault::Link);
            }
        }
        Ok(())
    }

    /// Opens a regular file in this folder. Only the handle that comes back may be read.
    pub(crate) fn open_file(&self, name: &OsStr) -> Checked<File> {
        let place = self.place(name)?;
        if !look(&place)?.is_file() {
            return Err(Fault::WrongKind);
        }
        let file = open_regular(&place).map_err(|_| refused(&place))?;
        if !file.metadata().map_err(|_| Fault::Failed)?.is_file() {
            return Err(Fault::Link);
        }
        self.unmoved()?;
        Ok(file)
    }

    /// Whether a file may be saved as `name`: nothing or a regular file is there.
    pub(crate) fn accepts(&self, name: &OsStr) -> Checked<()> {
        match look(&self.place(name)?) {
            Ok(meta) if !meta.is_file() => Err(Fault::WrongKind),
            Ok(_) | Err(Fault::Missing) => Ok(()),
            Err(fault) => Err(fault),
        }
    }

    /// A new file in this folder. Dropping it deletes it, even after this `Folder` is gone.
    pub(crate) fn temporary(&self) -> Checked<Temporary> {
        let folder = self.last()?;
        let file = Temporary {
            file: NamedTempFile::new_in(&folder.reach).map_err(|_| Fault::Failed)?,
            _folder: Arc::clone(folder),
        };
        self.unmoved()?;
        Ok(file)
    }

    /// Gives a file from `temporary` its name. The rename replaces a link and does not follow it.
    pub(crate) fn persist(&self, temporary: Temporary, name: &OsStr) -> Checked<()> {
        self.unmoved()?;
        let place = self.place(name)?;
        // The folder stays open until the end of this block, so a file that fails is deleted.
        let Temporary { file, _folder } = temporary;
        file.persist(place).map_err(|_| Fault::Failed)?;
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
        assert_ne!(folder.reach().unwrap(), folder.path());
        fs::rename(base.join("work"), base.join("moved")).unwrap();
        fs::create_dir(base.join("work")).unwrap();
        fs::write(base.join("work/file"), "other").unwrap();
        let place = folder.place(OsStr::new("file")).unwrap();
        assert_eq!(text(open_regular(&place).unwrap()), "mine");
        let file = NamedTempFile::new_in(folder.reach().unwrap()).unwrap();
        file.persist(folder.place(OsStr::new("new")).unwrap())
            .unwrap();
        assert!(base.join("moved/new").exists() && !base.join("work/new").exists());
    }

    /// As without /proc, or on a volume that /.vol does not know. The plain path would do, but
    /// nothing may be read, created or renamed through it.
    #[test]
    fn a_folder_without_an_anchor_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        fs::write(base.join("file"), "mine").unwrap();
        let none: Anchor = |_, _| None;
        for create in [false, true] {
            for path in [base.clone(), base.join("new"), base.join("new/deep")] {
                let folder = Folder::walk(&path, create, none);
                assert_eq!(folder.err(), Some(Fault::Unanchored), "{path:?} {create}");
            }
        }
        // Only the last folder is on such a volume.
        let last: Anchor = |handle, place| {
            let inside = fs::metadata(place.join("file")).is_ok();
            if inside { None } else { anchor(handle, place) }
        };
        for path in [base.clone(), base.join("new")] {
            let folder = Folder::walk(&path, true, last);
            assert_eq!(folder.err(), Some(Fault::Unanchored), "{path:?}");
        }
        // Even a folder that lost its way does not fall back to its name.
        let mut folder = Folder::open(&base).unwrap();
        let file = folder.temporary().unwrap();
        // The handles stay open, so that only the way to the folder is lost and not the folder.
        let _kept = std::mem::take(&mut folder.steps);
        let name = OsStr::new("file");
        assert_eq!(folder.open_file(name).err(), Some(Fault::Unanchored));
        assert_eq!(folder.accepts(name), Err(Fault::Unanchored));
        assert_eq!(folder.temporary().err(), Some(Fault::Unanchored));
        assert_eq!(folder.persist(file, name), Err(Fault::Unanchored));
        assert_eq!(fs::read_to_string(base.join("file")).unwrap(), "mine");
        assert_eq!(fs::read_dir(&base).unwrap().count(), 1);
    }

    /// On Linux the path of a temporary file ends with the handle of its folder, so that has to stay
    /// open for as long as there is a file to delete.
    #[test]
    fn a_temporary_file_keeps_its_folder_open() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let count = || fs::read_dir(&base).unwrap().count();
        let folder = Folder::open(&base).unwrap();
        let held = Arc::downgrade(folder.last().unwrap());
        let file = folder.temporary().unwrap();
        drop(folder);
        assert!(held.upgrade().is_some());
        assert_eq!(count(), 1);
        drop(file);
        assert!(held.upgrade().is_none());
        assert_eq!(count(), 0);
        // A rename that fails deletes the file, too.
        let folder = Folder::open(&base).unwrap();
        fs::create_dir(base.join("taken")).unwrap();
        let file = folder.temporary().unwrap();
        let failed = folder.persist(file, OsStr::new("taken"));
        assert_eq!(failed, Err(Fault::Failed));
        assert_eq!(count(), 1);
    }

    /// The rules for Windows, which hold on any system.
    #[test]
    fn windows_holds_names_and_compares_what_it_knows() {
        const SHARE_DELETE: u32 = 0x4;
        assert_eq!(hold::SHARE & SHARE_DELETE, 0);
        // A handle only holds the name if it may do one of these.
        for access in hold::FOLDER_ACCESS {
            assert_ne!(access & (hold::GENERIC_READ | hold::TRAVERSE), 0);
        }
        let known: Option<Traits> = Some((r"\\?\C:\work".into(), true, 7));
        assert!(same(&known, &known.clone()));
        for other in [
            Some((r"\\?\C:\victim".into(), true, 7)),
            Some((r"\\?\C:\work".into(), false, 7)),
            Some((r"\\?\C:\work".into(), true, 8)),
            None,
        ] {
            assert!(!same(&known, &other) && !same(&other, &known), "{other:?}");
        }
        assert!(!same::<Traits>(&None, &None));
    }

    #[cfg(windows)]
    #[test]
    fn an_open_folder_keeps_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        fs::create_dir_all(base.join("above/work")).unwrap();
        fs::create_dir(base.join("other")).unwrap();
        let folder = Folder::open(&base.join("above/work")).unwrap();
        for name in ["above", "above/work"] {
            assert!(fs::rename(base.join(name), base.join("moved")).is_err());
            assert!(fs::remove_dir(base.join(name)).is_err());
        }
        let name = OsStr::new("file");
        folder.persist(folder.temporary().unwrap(), name).unwrap();
        assert_eq!(text(folder.open_file(name).unwrap()), "");
        assert_eq!(folder.unmoved(), Ok(()));
        // The identity of another folder is another one.
        let other = Folder::open(&base.join("other")).unwrap();
        let identity = |folder: &Folder| folder.steps.last().unwrap().identity.clone();
        assert!(!same(&identity(&folder), &identity(&other)));
        drop(folder);
        fs::rename(base.join("above"), base.join("moved")).unwrap();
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
