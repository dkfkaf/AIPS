//! Passive, nonblocking Ethernet capture and graceful stop signals on Linux.

use std::error::Error;
use std::ffi::{CStr, CString, OsStr, c_char, c_int, c_uint};
use std::fmt;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use crate::capture::{
    CaptureError, CaptureHandle, CaptureRead, DLT_EN10MB, MAX_CAPTURE_BYTES, PCAP_ERRBUF_SIZE,
    RawCapture, RecordError, error_buffer_message,
};
use crate::packet::PacketEnvelope;

const PACKET_BUFFER_TIMEOUT_MS: c_int = 100;
const MAX_POLL_INTERVAL_US: libc::suseconds_t = 100_000;

// The Unix pcap_stat ABI contains these three unsigned int fields.
#[repr(C)]
#[derive(Default)]
struct RawStatistics {
    received: c_uint,
    dropped: c_uint,
    interface_dropped: c_uint,
}

#[link(name = "pcap")]
unsafe extern "C" {
    fn pcap_create(device: *const c_char, errors: *mut c_char) -> *mut RawCapture;
    fn pcap_set_snaplen(capture: *mut RawCapture, length: c_int) -> c_int;
    fn pcap_set_promisc(capture: *mut RawCapture, enabled: c_int) -> c_int;
    fn pcap_set_timeout(capture: *mut RawCapture, timeout_ms: c_int) -> c_int;
    fn pcap_set_immediate_mode(capture: *mut RawCapture, enabled: c_int) -> c_int;
    fn pcap_activate(capture: *mut RawCapture) -> c_int;
    fn pcap_statustostr(status: c_int) -> *const c_char;
    fn pcap_setnonblock(capture: *mut RawCapture, enabled: c_int, errors: *mut c_char) -> c_int;
    fn pcap_get_selectable_fd(capture: *mut RawCapture) -> c_int;
    fn pcap_get_required_select_timeout(capture: *mut RawCapture) -> *const libc::timeval;
    fn pcap_stats(capture: *mut RawCapture, statistics: *mut RawStatistics) -> c_int;
}

#[derive(Debug)]
pub enum LiveCaptureError {
    InvalidConfig,
    Create(String),
    Configure(String),
    Activate(String),
    UnsupportedLink,
    Nonblocking(String),
    SelectableDescriptor,
    AlreadyRun,
    InvalidStopRequest,
    InvalidRecord,
    Timestamp(CaptureError),
    Read(String),
    RequiredTimeout,
    Wait,
    DescriptorFailed,
    AlreadyHandlingSignals,
    InterruptHandler,
    TerminationHandler,
}

impl fmt::Display for LiveCaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidConfig => "Live capture requires a valid interface and positive count.",
            Self::Create(message) => return write!(f, "Cannot create live capture: {message}"),
            Self::Configure(message) => {
                return write!(f, "Cannot configure live capture: {message}");
            }
            Self::Activate(message) => return write!(f, "Cannot activate live capture: {message}"),
            Self::UnsupportedLink => {
                "Unsupported live link type; Ethernet (DLT_EN10MB) is required."
            }
            Self::Nonblocking(message) => {
                return write!(f, "Cannot enable nonblocking capture: {message}");
            }
            Self::SelectableDescriptor => "Live device has no supported selectable descriptor.",
            Self::AlreadyRun => "Live source requires a handler and runs once.",
            Self::InvalidStopRequest => "Invalid external stop request.",
            Self::InvalidRecord => "Invalid live capture record.",
            Self::Timestamp(error) => return fmt::Display::fmt(error, f),
            Self::Read(message) => {
                return write!(f, "Live capture stopped unexpectedly: {message}");
            }
            Self::RequiredTimeout => "Invalid libpcap required timeout.",
            Self::Wait => "Cannot wait for live capture.",
            Self::DescriptorFailed => "Live capture descriptor failed.",
            Self::AlreadyHandlingSignals => "Live signal handlers are already installed.",
            Self::InterruptHandler => "Cannot install live interrupt handler.",
            Self::TerminationHandler => "Cannot install live termination handler.",
        };
        f.write_str(message)
    }
}

impl Error for LiveCaptureError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiveStopReason {
    Requested,
    Sigint,
    Sigterm,
    PacketLimit,
}

impl LiveStopReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Sigint => "sigint",
            Self::Sigterm => "sigterm",
            Self::PacketLimit => "packet_limit",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LiveCaptureResult {
    pub reason: LiveStopReason,
    pub packets: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CaptureStats {
    pub available: bool,
    pub received: u64,
    pub dropped: u64,
    pub interface_dropped: u64,
    pub counter_bits: u32,
    pub error: String,
}

/// Owns one capture handle. Packet bytes remain valid for one callback.
pub struct LiveCapture {
    handle: CaptureHandle,
    selectable_fd: c_int,
    packet_limit: Option<u64>,
    warning: String,
    ran: bool,
}

impl LiveCapture {
    pub fn open(interface: &OsStr, packet_limit: Option<u64>) -> Result<Self, LiveCaptureError> {
        let name = interface.as_bytes();
        if name.is_empty() || name.len() >= libc::IFNAMSIZ || packet_limit == Some(0) {
            return Err(LiveCaptureError::InvalidConfig);
        }
        let name = CString::new(name).map_err(|_| LiveCaptureError::InvalidConfig)?;
        let mut errors = [0; PCAP_ERRBUF_SIZE];
        // SAFETY: The name is NUL-terminated and errors is writable for the libpcap buffer size.
        let raw = unsafe { pcap_create(name.as_ptr(), errors.as_mut_ptr().cast()) };
        // SAFETY: A non-null handle returned by pcap_create is newly allocated and owned here.
        let handle = unsafe { CaptureHandle::from_raw(raw) }
            .ok_or_else(|| LiveCaptureError::Create(error_buffer_message(&errors)))?;
        let configure = |status| {
            if status == 0 {
                Ok(())
            } else {
                Err(LiveCaptureError::Configure(handle.error_message()))
            }
        };
        // SAFETY: The exclusively owned handle is still inactive during configuration.
        unsafe {
            configure(pcap_set_snaplen(raw, MAX_CAPTURE_BYTES))?;
            configure(pcap_set_promisc(raw, 0))?;
            configure(pcap_set_timeout(raw, PACKET_BUFFER_TIMEOUT_MS))?;
            configure(pcap_set_immediate_mode(raw, 1))?;
        }
        // SAFETY: Configuration succeeded on this inactive libpcap handle.
        let status = unsafe { pcap_activate(raw) };
        if status < 0 {
            return Err(LiveCaptureError::Activate(handle.error_message()));
        }
        let warning = if status > 0 {
            // SAFETY: pcap_statustostr returns a static, NUL-terminated description.
            unsafe { CStr::from_ptr(pcap_statustostr(status)) }
                .to_string_lossy()
                .into_owned()
        } else {
            String::new()
        };
        if handle.link_type() != DLT_EN10MB {
            return Err(LiveCaptureError::UnsupportedLink);
        }
        // SAFETY: The handle is active and the error array has PCAP_ERRBUF_SIZE writable bytes.
        if unsafe { pcap_setnonblock(raw, 1, errors.as_mut_ptr().cast()) } != 0 {
            return Err(LiveCaptureError::Nonblocking(error_buffer_message(&errors)));
        }
        // SAFETY: The active handle owns this descriptor for the rest of its lifetime.
        let selectable_fd = unsafe { pcap_get_selectable_fd(raw) };
        if selectable_fd < 0 {
            return Err(LiveCaptureError::SelectableDescriptor);
        }
        Ok(Self {
            handle,
            selectable_fd,
            packet_limit,
            warning,
            ran: false,
        })
    }

    pub fn activation_warning(&self) -> &str {
        &self.warning
    }

    pub fn run(
        &mut self,
        mut handler: impl FnMut(PacketEnvelope<'_>) -> Result<(), Box<dyn Error>>,
        mut stop: impl FnMut() -> Option<LiveStopReason>,
    ) -> Result<LiveCaptureResult, Box<dyn Error>> {
        if self.ran {
            return Err(LiveCaptureError::AlreadyRun.into());
        }
        self.ran = true;
        let mut packets = 0;
        loop {
            if let Some(reason) = stop() {
                if reason == LiveStopReason::PacketLimit {
                    return Err(LiveCaptureError::InvalidStopRequest.into());
                }
                return Ok(LiveCaptureResult { reason, packets });
            }
            if self.packet_limit.is_some_and(|limit| packets >= limit) {
                return Ok(LiveCaptureResult {
                    reason: LiveStopReason::PacketLimit,
                    packets,
                });
            }
            match self.handle.read(MAX_CAPTURE_BYTES as u32) {
                Ok(CaptureRead::Packet(packet)) => {
                    handler(packet)?;
                    packets += 1;
                }
                Ok(CaptureRead::Idle) => self.wait()?,
                Ok(CaptureRead::Status(_, message)) => {
                    return Err(LiveCaptureError::Read(message).into());
                }
                Err(RecordError::Timestamp(error)) => {
                    return Err(LiveCaptureError::Timestamp(error).into());
                }
                Err(RecordError::MissingData | RecordError::Length) => {
                    return Err(LiveCaptureError::InvalidRecord.into());
                }
            }
        }
    }

    fn wait(&self) -> Result<(), LiveCaptureError> {
        // SAFETY: The active handle keeps any non-null timeout pointer valid for this read.
        let required = unsafe { pcap_get_required_select_timeout(self.handle.as_ptr()).as_ref() };
        let micros = match required {
            Some(value) => {
                if value.tv_sec < 0 || !(0..1_000_000).contains(&value.tv_usec) {
                    return Err(LiveCaptureError::RequiredTimeout);
                }
                if value.tv_sec == 0 {
                    MAX_POLL_INTERVAL_US.min(value.tv_usec)
                } else {
                    MAX_POLL_INTERVAL_US
                }
            }
            None => MAX_POLL_INTERVAL_US,
        };
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: micros * 1000,
        };
        let mut descriptor = libc::pollfd {
            fd: self.selectable_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: The handle owns the selectable descriptor and the two arguments have
        // the exact array length and initialized timeout required by ppoll.
        let ready = unsafe { libc::ppoll(&mut descriptor, 1, &timeout, ptr::null()) };
        if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(LiveCaptureError::Wait);
        }
        if ready > 0 && descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(LiveCaptureError::DescriptorFailed);
        }
        Ok(())
    }

    pub fn snapshot_stats(&self) -> CaptureStats {
        let mut raw = RawStatistics::default();
        let counter_bits = c_uint::BITS;
        // SAFETY: The capture is active, and raw is writable for the Linux pcap_stat ABI.
        if unsafe { pcap_stats(self.handle.as_ptr(), &mut raw) } != 0 {
            let mut error = self.handle.error_message();
            error.truncate(error.floor_char_boundary(4096));
            return CaptureStats {
                counter_bits,
                error,
                ..CaptureStats::default()
            };
        }
        CaptureStats {
            available: true,
            counter_bits,
            received: u64::from(raw.received),
            dropped: u64::from(raw.dropped),
            interface_dropped: u64::from(raw.interface_dropped),
            error: String::new(),
        }
    }
}

static SIGNAL_HANDLERS_ACTIVE: AtomicBool = AtomicBool::new(false);
static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn remember_stop_signal(number: c_int) {
    // A lock-free atomic is safe in a signal handler and retains the first signal.
    let _ = STOP_SIGNAL.compare_exchange(0, number, Ordering::Relaxed, Ordering::Relaxed);
}

/// Installs process-wide SIGINT/SIGTERM handlers while one capture run is active.
pub struct RunSignals {
    previous_interrupt: libc::sigaction,
    previous_termination: libc::sigaction,
}

impl RunSignals {
    pub fn install() -> Result<Self, LiveCaptureError> {
        SIGNAL_HANDLERS_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| LiveCaptureError::AlreadyHandlingSignals)?;
        STOP_SIGNAL.store(0, Ordering::Relaxed);

        // SAFETY: A zeroed Linux sigaction has valid field representations, and
        // sigemptyset initializes the mask before the structure is used by sigaction.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = remember_stop_signal as *const () as libc::sighandler_t;
        let mut previous_interrupt = MaybeUninit::<libc::sigaction>::zeroed();
        let mut previous_termination = MaybeUninit::<libc::sigaction>::zeroed();
        // SAFETY: The provided structures have the Linux ABI, the signals are valid,
        // and the kernel stores prior actions into writable structures on success.
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaddset(&mut action.sa_mask, libc::SIGINT);
            libc::sigaddset(&mut action.sa_mask, libc::SIGTERM);
            if libc::sigaction(libc::SIGINT, &action, previous_interrupt.as_mut_ptr()) != 0 {
                SIGNAL_HANDLERS_ACTIVE.store(false, Ordering::Release);
                return Err(LiveCaptureError::InterruptHandler);
            }
            if libc::sigaction(libc::SIGTERM, &action, previous_termination.as_mut_ptr()) != 0 {
                libc::sigaction(libc::SIGINT, previous_interrupt.as_ptr(), ptr::null_mut());
                SIGNAL_HANDLERS_ACTIVE.store(false, Ordering::Release);
                return Err(LiveCaptureError::TerminationHandler);
            }
            Ok(Self {
                previous_interrupt: previous_interrupt.assume_init(),
                previous_termination: previous_termination.assume_init(),
            })
        }
    }

    pub fn stop_reason(&self) -> Option<LiveStopReason> {
        match STOP_SIGNAL.load(Ordering::Relaxed) {
            libc::SIGINT => Some(LiveStopReason::Sigint),
            libc::SIGTERM => Some(LiveStopReason::Sigterm),
            _ => None,
        }
    }
}

impl Drop for RunSignals {
    fn drop(&mut self) {
        // SAFETY: These actions were initialized by successful sigaction calls.
        unsafe {
            libc::sigaction(libc::SIGTERM, &self.previous_termination, ptr::null_mut());
            libc::sigaction(libc::SIGINT, &self.previous_interrupt, ptr::null_mut());
        }
        SIGNAL_HANDLERS_ACTIVE.store(false, Ordering::Release);
    }
}
