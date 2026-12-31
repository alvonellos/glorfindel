//! Reads the time at which Windows last changed anything about a file.
//!
//! NOTE(2026-12-31, Claude): a program can set a file's "modified" date back to
//! hide that it changed the contents. Windows also keeps a change time, which
//! that does not reset. Rust's standard library can't read it yet and no
//! maintained crate wraps it, so the call lives here, alone, to keep unsafe code
//! out of every other crate. Special calls can still forge the change time, so it
//! makes hiding harder and not impossible. A full scan reads everything.

/// Convert a Windows time (tenths of microseconds since 1601) to milliseconds
/// since 1970. Zero means the file system keeps no such time.
///
/// ```
/// use glorfindel_winfile::to_millis;
/// assert_eq!(to_millis(116_444_736_000_000_000), Some(0));
/// assert_eq!(to_millis(0), None);
/// ```
pub fn to_millis(windows: i64) -> Option<i64> {
    (windows > 0).then(|| (windows - 116_444_736_000_000_000).div_euclid(10_000))
}

/// When anything about this open file last changed, in milliseconds since 1970.
#[cfg(windows)]
pub fn change_time(file: &std::fs::File) -> std::io::Result<Option<i64>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_BASIC_INFO, FileBasicInfo, GetFileInformationByHandleEx,
    };
    let mut info = FILE_BASIC_INFO::default();
    // SAFETY: the handle stays open because `file` is borrowed for the whole
    // call. The pointer and the size describe `info`, a plain structure of the
    // type that `FileBasicInfo` asks for, and Windows keeps neither afterwards.
    #[allow(unsafe_code)]
    let done = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileBasicInfo,
            (&raw mut info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if done == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(to_millis(info.ChangeTime))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_before_1970_are_negative() {
        assert_eq!(to_millis(116_444_736_000_000_000 - 1), Some(-1));
        assert_eq!(to_millis(-5), None);
    }

    #[cfg(windows)]
    #[test]
    fn setting_the_modified_date_back_does_not_reset_the_change_time() {
        use std::time::{Duration, SystemTime};
        let mut temp = tempfile::NamedTempFile::new().unwrap();
        let before = change_time(temp.as_file()).unwrap().unwrap();
        let modified = temp.as_file().metadata().unwrap().modified().unwrap();
        assert!(modified <= SystemTime::now());
        std::thread::sleep(Duration::from_millis(50));
        std::io::Write::write_all(temp.as_file_mut(), b"changed").unwrap();
        temp.as_file().set_modified(modified).unwrap();
        let after = change_time(temp.as_file()).unwrap().unwrap();
        assert_eq!(
            temp.as_file().metadata().unwrap().modified().unwrap(),
            modified
        );
        assert!(after > before);
    }
}
