//! Streaming offline PCAP and PCAPNG reader and shared libpcap record decoding.

use std::ffi::{CStr, CString, c_char, c_int, c_long, c_uint};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::NonNull;

use pcap::{Capture, Linktype, Offline};

use crate::packet::{PacketEnvelope, PacketLayer};

#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
compile_error!("The libpcap capture reader requires the 64-bit Linux timeval ABI.");

pub(crate) const PCAP_ERRBUF_SIZE: usize = 256;
const PCAP_TSTAMP_PRECISION_MICRO: c_uint = 0;
pub(crate) const MAX_CAPTURE_BYTES: c_int = 262_144;
const MICROSECONDS_PER_SECOND: c_long = 1_000_000;

#[repr(C)]
pub(crate) struct RawCapture {
    _private: [u8; 0],
}

#[link(name = "pcap")]
unsafe extern "C" {
    fn pcap_open_offline_with_tstamp_precision(
        path: *const c_char,
        precision: c_uint,
        error_buffer: *mut c_char,
    ) -> *mut RawCapture;
    fn pcap_snapshot(handle: *mut RawCapture) -> c_int;
    fn pcap_geterr(handle: *mut RawCapture) -> *mut c_char;
}

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("A file path and packet handler are required; stdin is unsupported.")]
    InvalidPath,
    #[error("Cannot open PCAP: {0}")]
    Open(String),
    #[error("Unsupported PCAP link type; Ethernet (DLT_EN10MB) is required.")]
    UnsupportedLinkType,
    #[error("PCAP snapshot length exceeds the supported 262144-byte limit.")]
    SnapshotLength,
    #[error("Cannot read PCAP: {0}")]
    Read(String),
    #[error("Unexpected offline PCAP read result.")]
    UnexpectedRead,
    #[error("PCAP record exceeds the snapshot length.")]
    RecordLength,
    #[error("Invalid PCAP timestamp.")]
    InvalidTimestamp,
    #[error("PCAP timestamp overflows microseconds.")]
    TimestampOverflow,
}

/// The caller must supply an open libpcap handle for the duration of this call.
pub(crate) unsafe fn capture_error_message(raw: *mut RawCapture) -> String {
    // SAFETY: libpcap owns this NUL-terminated buffer for the lifetime of the handle.
    unsafe { CStr::from_ptr(pcap_geterr(raw)) }
        .to_string_lossy()
        .into_owned()
}

pub(crate) fn envelope(
    packet: pcap::Packet<'_>,
    maximum: u32,
) -> Result<PacketEnvelope<'_>, CaptureError> {
    if packet.header.caplen > maximum {
        return Err(CaptureError::RecordLength);
    }
    Ok(PacketEnvelope {
        bytes: packet.data,
        original_length: packet.header.len,
        captured_at_us: timestamp_us(&packet.header.ts)?,
        layer: PacketLayer::Ethernet,
    })
}

pub(crate) fn error_buffer_message(buffer: &[u8; PCAP_ERRBUF_SIZE]) -> String {
    let length = buffer
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(buffer.len());
    String::from_utf8_lossy(&buffer[..length]).into_owned()
}

/// An offline Ethernet capture with microsecond timestamps.
pub struct OfflineCapture {
    handle: Capture<Offline>,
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
        // Use the native opener to preserve non-UTF-8 Unix paths and diagnostic text.
        let raw = NonNull::new(raw_handle)
            .ok_or_else(|| CaptureError::Open(error_buffer_message(&error_buffer)))?;
        let handle = Capture::<Offline>::from(raw.cast());
        if handle.get_datalink() != Linktype::ETHERNET {
            return Err(CaptureError::UnsupportedLinkType);
        }
        // SAFETY: The handle remains open and exclusively owned by the offline capture.
        let snapshot_bytes = unsafe { pcap_snapshot(handle.as_ptr().cast()) };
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
        let raw = self.handle.as_ptr().cast();
        match self.handle.next_packet() {
            Ok(packet) => envelope(packet, self.snapshot_bytes).map(Some),
            Err(pcap::Error::NoMorePackets) => Ok(None),
            Err(pcap::Error::TimeoutExpired) => Err(CaptureError::UnexpectedRead),
            // SAFETY: the handle remains open after a failed read.
            Err(_) => Err(CaptureError::Read(unsafe { capture_error_message(raw) })),
        }
    }
}

fn timestamp_us(timestamp: &libc::timeval) -> Result<i64, CaptureError> {
    if timestamp.tv_sec < 0 || !(0..MICROSECONDS_PER_SECOND).contains(&timestamp.tv_usec) {
        return Err(CaptureError::InvalidTimestamp);
    }

    let total_us = i128::from(timestamp.tv_sec) * i128::from(MICROSECONDS_PER_SECOND)
        + i128::from(timestamp.tv_usec);
    i64::try_from(total_us).map_err(|_| CaptureError::TimestampOverflow)
}
