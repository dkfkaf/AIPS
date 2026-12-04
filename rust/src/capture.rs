//! Streaming offline PCAP and PCAPNG reader and shared libpcap record decoding.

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
pub(crate) const PCAP_ERRBUF_SIZE: usize = 256;
const PCAP_TSTAMP_PRECISION_MICRO: c_uint = 0;
pub(crate) const DLT_EN10MB: c_int = 1;
pub(crate) const MAX_CAPTURE_BYTES: c_int = 262_144;
const MICROSECONDS_PER_SECOND: c_long = 1_000_000;

#[repr(C)]
pub(crate) struct RawCapture {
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

pub(crate) struct CaptureHandle(NonNull<RawCapture>);

pub(crate) enum CaptureRead<'a> {
    Packet(PacketEnvelope<'a>),
    Idle,
    Status(c_int, String),
}

pub(crate) enum RecordError {
    MissingData,
    Length,
    Timestamp(CaptureError),
}

impl CaptureHandle {
    /// # Safety
    ///
    /// The non-null pointer must be a newly opened, exclusively owned libpcap handle.
    pub(crate) unsafe fn from_raw(raw: *mut RawCapture) -> Option<Self> {
        NonNull::new(raw).map(Self)
    }

    pub(crate) fn as_ptr(&self) -> *mut RawCapture {
        self.0.as_ptr()
    }

    pub(crate) fn link_type(&self) -> c_int {
        // SAFETY: The owned libpcap handle is open and initialized for capture.
        unsafe { pcap_datalink(self.as_ptr()) }
    }

    pub(crate) fn error_message(&self) -> String {
        // SAFETY: pcap_geterr returns the owned handle's NUL-terminated error buffer.
        let message = unsafe { CStr::from_ptr(pcap_geterr(self.as_ptr())) };
        message.to_string_lossy().into_owned()
    }

    pub(crate) fn read(&mut self, maximum_length: u32) -> Result<CaptureRead<'_>, RecordError> {
        let mut header = ptr::null_mut();
        let mut data = ptr::null();
        // SAFETY: The owned handle is open and both output pointers are writable.
        let status = unsafe { pcap_next_ex(self.as_ptr(), &mut header, &mut data) };
        match status {
            0 => return Ok(CaptureRead::Idle),
            1 => {}
            _ => return Ok(CaptureRead::Status(status, self.error_message())),
        }

        // SAFETY: Libpcap supplies an initialized header on success. The header
        // remains valid until another read or close, and as_ref checks for null.
        let header = unsafe { header.as_ref() }.ok_or(RecordError::MissingData)?;
        if data.is_null() && header.captured_length != 0 {
            return Err(RecordError::MissingData);
        }
        if header.captured_length > maximum_length {
            return Err(RecordError::Length);
        }
        let captured_at_us = timestamp_us(&header.timestamp).map_err(RecordError::Timestamp)?;

        let bytes = if header.captured_length == 0 {
            &[]
        } else {
            // SAFETY: A successful read provides captured_length initialized
            // bytes at the non-null pointer. The packet borrows this handle,
            // preventing another read or close while the bytes are used.
            unsafe { slice::from_raw_parts(data, header.captured_length as usize) }
        };
        Ok(CaptureRead::Packet(PacketEnvelope {
            bytes,
            original_length: header.original_length,
            captured_at_us,
            layer: PacketLayer::Ethernet,
        }))
    }
}

pub(crate) fn error_buffer_message(buffer: &[u8; PCAP_ERRBUF_SIZE]) -> String {
    let length = buffer
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(buffer.len());
    String::from_utf8_lossy(&buffer[..length]).into_owned()
}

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
        // SAFETY: pcap_open_offline_with_tstamp_precision transfers ownership of its result.
        let handle = unsafe { CaptureHandle::from_raw(raw_handle) }
            .ok_or_else(|| CaptureError::Open(error_buffer_message(&error_buffer)))?;
        if handle.link_type() != DLT_EN10MB {
            return Err(CaptureError::UnsupportedLinkType);
        }
        // SAFETY: The handle remains open and exclusively owned by CaptureHandle.
        let snapshot_bytes = unsafe { pcap_snapshot(handle.as_ptr()) };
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
        match self.handle.read(self.snapshot_bytes) {
            Ok(CaptureRead::Packet(packet)) => Ok(Some(packet)),
            Ok(CaptureRead::Status(PCAP_ERROR_BREAK, _)) => Ok(None),
            Ok(CaptureRead::Status(PCAP_ERROR, message)) => Err(CaptureError::Read(message)),
            Ok(CaptureRead::Idle | CaptureRead::Status(..)) | Err(RecordError::MissingData) => {
                Err(CaptureError::UnexpectedRead)
            }
            Err(RecordError::Length) => Err(CaptureError::RecordLength),
            Err(RecordError::Timestamp(error)) => Err(error),
        }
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
