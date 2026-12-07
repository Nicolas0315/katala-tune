//! Filesystem capacity of a caller-supplied directory, in bytes.
#[cfg(unix)]
use std::{io, path::Path};

#[cfg(unix)]
fn block_bytes(count: u64, size: u64) -> io::Result<u64> {
    count.checked_mul(size).ok_or_else(|| io::Error::other("capacity overflow"))
}

#[cfg(unix)]
pub fn available(path: &Path) -> io::Result<u64> {
    let info = rustix::fs::statvfs(path)?;
    block_bytes(info.f_bavail, info.f_frsize)
}

/// Total bytes and raw bytes available to this caller, from one filesystem observation.
#[cfg(target_os = "macos")]
pub fn capacity(path: &Path) -> io::Result<(u64, u64)> {
    let info = rustix::fs::statvfs(path)?;
    Ok((block_bytes(info.f_blocks, info.f_frsize)?, block_bytes(info.f_bavail, info.f_frsize)?))
}

/// Capacity that macOS can make available for important usage, including purgeable bytes.
#[cfg(target_os = "macos")]
pub fn important_available(path: &Path) -> Option<u64> {
    use objc2::rc::autoreleasepool;
    use objc2_foundation::{NSArray, NSNumber, NSURL, NSURLVolumeAvailableCapacityForImportantUsageKey};
    autoreleasepool(|_| {
        let url = NSURL::from_directory_path(path)?;
        // SAFETY: Foundation exports this immutable key on the supported macOS versions.
        #[allow(unsafe_code)]
        let key = unsafe { NSURLVolumeAvailableCapacityForImportantUsageKey };
        let values = url.resourceValuesForKeys_error(&NSArray::from_slice(&[key])).ok()?;
        let value = values.objectForKey(key)?.downcast::<NSNumber>().ok()?;
        u64::try_from(value.longLongValue()).ok()
    })
}
