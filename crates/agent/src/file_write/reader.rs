//! Linux BPF ring consumer with explicit batch acknowledgement. The parent
//! never consumes an Enforce ring. The replacement holder resumes at the
//! kernel's shared consumer position if the prior holder exits.
use super::Result;
use std::{
    io,
    os::fd::{AsRawFd, OwnedFd},
    ptr::NonNull,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
};
const CAPACITY: usize = 256 * 1024; // decisions.max_entries in file_write_guard.bpf.c
struct Mapping {
    start: NonNull<u8>,
    len: usize,
}
#[allow(unsafe_code)]
impl Mapping {
    fn new(fd: &OwnedFd, len: usize, prot: i32, offset: usize) -> io::Result<Self> {
        // The size and page-aligned offsets follow BPF_MAP_TYPE_RINGBUF's mmap ABI.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                prot,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                offset as _,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            start: NonNull::new(ptr.cast()).expect("mapping at null"),
            len,
        })
    }
    fn position(&self) -> &AtomicUsize {
        // Both metadata pages begin with a naturally aligned unsigned long.
        unsafe { &*self.start.as_ptr().cast() }
    }
}
#[allow(unsafe_code)]
impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.start.as_ptr().cast(), self.len) };
    }
}
pub(super) struct Reader {
    consumer: Mapping,
    producer: Mapping,
    page: usize,
}
impl Reader {
    #[allow(unsafe_code)]
    pub(super) fn new(fd: OwnedFd) -> Result<Self> {
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })?;
        if !page.is_power_of_two() || page > CAPACITY {
            return Err("invalid ring page size".into());
        }
        Ok(Self {
            consumer: Mapping::new(&fd, page, libc::PROT_READ | libc::PROT_WRITE, 0)?,
            producer: Mapping::new(&fd, page + 2 * CAPACITY, libc::PROT_READ, page)?,
            page,
        })
    }
    #[allow(unsafe_code)]
    pub(super) fn peek(&self, mut visit: impl FnMut(&[u8])) -> Result<usize> {
        let mut pos = self.consumer.position().load(Ordering::Acquire);
        let end = self.producer.position().load(Ordering::Acquire);
        for _ in 0..super::journal::BATCH {
            let available = end.wrapping_sub(pos);
            if available == 0 {
                break;
            }
            if !(8..=CAPACITY).contains(&available) {
                return Err("invalid kernel ring positions".into());
            }
            // The second virtual mapping mirrors the first, so records spanning
            // its end are contiguous. The producer cannot reuse these bytes
            // until acknowledge publishes a new consumer position.
            let ptr = unsafe {
                self.producer
                    .start
                    .as_ptr()
                    .add(self.page + (pos & (CAPACITY - 1)))
            };
            let header = unsafe { &*ptr.cast::<AtomicU32>() }.load(Ordering::Acquire);
            if header & (1 << 31) != 0 {
                break;
            }
            let len = (header & 0x3fff_ffff) as usize;
            let extent = (len + 8).next_multiple_of(8);
            if extent > available {
                return Err("invalid kernel ring record length".into());
            }
            if header & (1 << 30) == 0 {
                visit(unsafe { std::slice::from_raw_parts(ptr.add(8), len) });
            }
            pos = pos.wrapping_add(extent);
        }
        Ok(pos)
    }
    pub(super) fn acknowledge(&self, pos: usize) {
        self.consumer.position().store(pos, Ordering::Release);
    }
}
