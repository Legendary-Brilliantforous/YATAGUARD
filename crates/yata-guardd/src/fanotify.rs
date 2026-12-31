//! Minimal raw Linux fanotify wrapper for execution permission checks and
//! write-close monitoring. Only libc syscalls are used; no external tools.

use std::io;
use std::mem::size_of;
use std::os::raw::{c_char, c_int, c_uint, c_void};

pub const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
pub const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
pub const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
pub const FAN_FS_ERROR: u64 = 0x0000_8000;

const FAN_CLASS_CONTENT: c_uint = 0x0000_0004;
const FAN_CLOEXEC: c_uint = 0x0000_0001;
const FAN_NONBLOCK: c_uint = 0x0000_0002;
const FAN_MARK_ADD: c_uint = 0x0000_0001;
const FAN_MARK_FILESYSTEM: c_uint = 0x0000_0100;
const FAN_ALLOW: u32 = 0x01;
const FAN_DENY: u32 = 0x02;
const AT_FDCWD: c_int = -100;

#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct EventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

#[repr(C)]
#[allow(dead_code)]
struct FanotifyResponse {
    fd: i32,
    response: u32,
}

extern "C" {
    fn fanotify_init(flags: c_uint, event_f_flags: c_uint) -> c_int;
    fn fanotify_mark(
        fanotify_fd: c_int,
        flags: c_uint,
        mask: u64,
        dirfd: c_int,
        pathname: *const c_char,
    ) -> c_int;
}

/// Handle to an initialized fanotify group marked on the root filesystem.
pub struct Fanotify {
    fd: c_int,
}

impl Fanotify {
    /// Initialize a content-class fanotify group and mark `/` for exec-perm
    /// and close-write events. Requires root/CAP_SYS_ADMIN; on failure the
    /// error string includes the kernel errno so the caller can fall back.
    pub fn open() -> Result<Self, String> {
        let flags = FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK;
        let fd = unsafe { fanotify_init(flags, 0) };
        if fd < 0 {
            return Err(format!(
                "fanotify_init failed: {}",
                io::Error::last_os_error()
            ));
        }
        let path = b"/\0";
        let mask = FAN_OPEN_EXEC_PERM | FAN_CLOSE_WRITE;
        let rc = unsafe {
            fanotify_mark(
                fd,
                FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                mask,
                AT_FDCWD,
                path.as_ptr() as *const c_char,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(format!("fanotify_mark / failed: {err}"));
        }
        Ok(Self { fd })
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    /// Send the permission response for one event fd. All other errors are
    /// intentionally ignored: the event is closed by the caller regardless.
    pub fn respond(&self, event_fd: i32, allow: bool) {
        let resp = FanotifyResponse {
            fd: event_fd,
            response: if allow { FAN_ALLOW } else { FAN_DENY },
        };
        unsafe {
            let _ = libc::write(
                self.fd,
                &resp as *const FanotifyResponse as *const c_void,
                size_of::<FanotifyResponse>(),
            );
        }
    }
}

impl Drop for Fanotify {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

pub struct RawEvent {
    pub mask: u64,
    pub fd: i32,
    pub pid: i32,
}

/// Parse a buffer filled by `read` into individual fanotify event records.
pub fn parse_events(buf: &[u8]) -> Vec<RawEvent> {
    let mut events = Vec::new();
    let header = size_of::<EventMetadata>();
    let mut offset = 0usize;
    while offset + header <= buf.len() {
        // SAFETY: bounds checked above and read_unaligned tolerates arbitrary
        // byte alignment within the read buffer.
        let meta =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const EventMetadata) };
        let event_len = meta.event_len as usize;
        if event_len < header {
            break;
        }
        let end = offset.saturating_add(event_len);
        if end > buf.len() {
            break;
        }
        events.push(RawEvent {
            mask: meta.mask,
            fd: meta.fd,
            pid: meta.pid,
        });
        offset = end;
    }
    events
}
