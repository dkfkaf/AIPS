//! Streaming offline PCAP and PCAPNG reader backed by libpcap.

use std::error::Error;
use std::ffi::{CStr, CString, c_char, c_int, c_long, c_uint};
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::slice;

use crate::packet::{PacketEnvelope, PacketLayer};

#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
compile_error!("The libpcap capture reader requires the 64-bit Linux timeval ABI.");

const PCAP_ERROR: c_int = -1;
const PCAP_ERROR_BREAK: c_int = -2;
const PCAP_ERRBUF_SIZE: usize = 256;
const PCAP_TSTAMP_PRECISION_MICRO: c_uint = 0;
const DLT_EN10MB: c_int = 1;
const MAX_CAPTURE_BYTES: c_int = 262_144;
const MICROSECONDS_PER_SECOND: c_long = 1_000_000;

#[repr(C)]
struct RawCapture {
    _private: [u8; 0],
}

// Matches the Linux libpcap ABI: pcap_pkthdr holds a timeval and two bpf_u_int32s.
#[repr(C)]
struct Timeval {
    seconds: c_long,
    microseconds: c_long,
}

#[repr(C)]
struct PacketHeader {
    timestamp: Timeval,
    captured_length: u32,
    original_length: u32,
}

#[link(name = "pcap")]
unsafe extern "C" {
    fn pcap_open_offline_with_tstamp_precision(
        path: *const c_char,
        precision: c_uint,
        error_buffer: *mut c_char,
    ) -> *mut RawCapture;
    fn pcap_datalink(handle: *mut RawCapture) -> c_int;
    fn pcap_snapshot(handle: *mut RawCapture) -> c_int;
    fn pcap_next_ex(
        handle: *mut RawCapture,
        header: *mut *mut PacketHeader,
        data: *mut *const u8,
    ) -> c_int;
    fn pcap_geterr(handle: *mut RawCapture) -> *mut c_char;
    fn pcap_close(handle: *mut RawCapture);
}

#[derive(Debug)]
pub enum CaptureError {
    InvalidPath,
    Open(String),
    UnsupportedLinkType,
    SnapshotLength,
    Read(String),
    UnexpectedRead,
    RecordLength,
    InvalidTimestamp,
    TimestampOverflow,
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath => {
                f.write_str("A file path and packet handler are required; stdin is unsupported.")
            }
            Self::Open(message) => write!(f, "Cannot open PCAP: {message}"),
            Self::UnsupportedLinkType => {
                f.write_str("Unsupported PCAP link type; Ethernet (DLT_EN10MB) is required.")
            }
            Self::SnapshotLength => {
                f.write_str("PCAP snapshot length exceeds the supported 262144-byte limit.")
            }
            Self::Read(message) => write!(f, "Cannot read PCAP: {message}"),
            Self::UnexpectedRead => f.write_str("Unexpected offline PCAP read result."),
            Self::RecordLength => f.write_str("PCAP record exceeds the snapshot length."),
            Self::InvalidTimestamp => f.write_str("Invalid PCAP timestamp."),
            Self::TimestampOverflow => f.write_str("PCAP timestamp overflows microseconds."),
        }
    }
}

impl Error for CaptureError {}

struct CaptureHandle(NonNull<RawCapture>);

impl Drop for CaptureHandle {
    fn drop(&mut self) {
        // SAFETY: This object exclusively owns a live libpcap handle.
        unsafe { pcap_close(self.0.as_ptr()) };
    }
}

/// An offline Ethernet capture with microsecond timestamps.
pub struct OfflineCapture {
    handle: CaptureHandle,
    snapshot_bytes: u32,
}

impl OfflineCapture {
    pub fn open(path: &Path) -> Result<Self, CaptureError> {
        let path_bytes = path.as_os_str().as_bytes();
        if path_bytes.is_empty() || path_bytes == b"-" {
            return Err(CaptureError::InvalidPath);
        }
        let path = CString::new(path_bytes).map_err(|_| CaptureError::InvalidPath)?;

        let mut error_buffer = [0; PCAP_ERRBUF_SIZE];
        // SAFETY: The path is NUL-terminated and errbuf has PCAP_ERRBUF_SIZE writable bytes.
        let raw_handle = unsafe {
            pcap_open_offline_with_tstamp_precision(
                path.as_ptr(),
                PCAP_TSTAMP_PRECISION_MICRO,
                error_buffer.as_mut_ptr().cast(),
            )
        };
        let Some(raw_handle) = NonNull::new(raw_handle) else {
            let length = error_buffer
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(error_buffer.len());
            let message = String::from_utf8_lossy(&error_buffer[..length]).into_owned();
            return Err(CaptureError::Open(message));
        };

        let handle = CaptureHandle(raw_handle);
        // SAFETY: pcap_open_offline_with_tstamp_precision returned this live handle.
        if unsafe { pcap_datalink(raw_handle.as_ptr()) } != DLT_EN10MB {
            return Err(CaptureError::UnsupportedLinkType);
        }
        // SAFETY: The handle remains open and exclusively owned by CaptureHandle.
        let snapshot_bytes = unsafe { pcap_snapshot(raw_handle.as_ptr()) };
        if !(1..=MAX_CAPTURE_BYTES).contains(&snapshot_bytes) {
            return Err(CaptureError::SnapshotLength);
        }
        Ok(Self {
            handle,
            snapshot_bytes: snapshot_bytes as u32,
        })
    }

    /// Returns the next packet, borrowing its bytes until the next read, or `None` at EOF.
    pub fn next_packet(&mut self) -> Result<Option<PacketEnvelope<'_>>, CaptureError> {
        let handle = self.handle.0.as_ptr();
        let mut header = ptr::null_mut();
        let mut data = ptr::null();
        // SAFETY: The owned handle is open and both output pointers are writable.
        let status = unsafe { pcap_next_ex(handle, &mut header, &mut data) };
        match status {
            PCAP_ERROR_BREAK => return Ok(None),
            PCAP_ERROR => {
                // SAFETY: pcap_geterr returns the handle's NUL-terminated error buffer.
                let message = unsafe { CStr::from_ptr(pcap_geterr(handle)) };
                return Err(CaptureError::Read(message.to_string_lossy().into_owned()));
            }
            1 => {}
            _ => return Err(CaptureError::UnexpectedRead),
        }

        // SAFETY: On success libpcap supplies an initialized header valid until
        // another read or close. as_ref also handles an unexpected null pointer.
        let header = unsafe { header.as_ref() }.ok_or(CaptureError::UnexpectedRead)?;
        if data.is_null() && header.captured_length != 0 {
            return Err(CaptureError::UnexpectedRead);
        }
        if header.captured_length > self.snapshot_bytes {
            return Err(CaptureError::RecordLength);
        }
        let captured_at_us = timestamp_us(&header.timestamp)?;

        let bytes = if header.captured_length == 0 {
            &[]
        } else {
            // SAFETY: A successful read provides captured_length initialized
            // bytes at the non-null data pointer. The packet borrows this
            // handle, preventing another read or close while the bytes are used.
            unsafe { slice::from_raw_parts(data, header.captured_length as usize) }
        };
        Ok(Some(PacketEnvelope {
            bytes,
            original_length: header.original_length,
            captured_at_us,
            layer: PacketLayer::Ethernet,
        }))
    }
}

fn timestamp_us(timestamp: &Timeval) -> Result<i64, CaptureError> {
    if timestamp.seconds < 0 || !(0..MICROSECONDS_PER_SECOND).contains(&timestamp.microseconds) {
        return Err(CaptureError::InvalidTimestamp);
    }

    let total_us = i128::from(timestamp.seconds) * i128::from(MICROSECONDS_PER_SECOND)
        + i128::from(timestamp.microseconds);
    i64::try_from(total_us).map_err(|_| CaptureError::TimestampOverflow)
}
