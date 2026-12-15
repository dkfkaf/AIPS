//! Synchronous Linux NFQUEUE binding. Queue policy remains owned by the caller.

use std::error::Error;
use std::ffi::{c_char, c_int, c_void};
use std::io;
use std::ops::{Deref, DerefMut};
use std::os::fd::BorrowedFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};
use std::slice;
use std::time::{SystemTime, UNIX_EPOCH};

use nix::poll::PollFlags;

use crate::engine::PacketResult;
use crate::live::LiveStopReason;
use crate::packet::PacketEnvelope;
use crate::socket_wait::{FAILED_EVENTS, wait_readable};

mod verdict;

pub use verdict::{InlineReceipt, QueueAction, VerdictReason};

const COPY_PACKET: u8 = 2;
const COPY_RANGE: u32 = 65_535;
const FAIL_OPEN: u32 = 1;
const RECEIVE_BYTES: usize = 131_072;
const WAIT_NANOSECONDS: libc::c_long = 100_000_000;

#[repr(C)]
struct RawHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct RawQueue {
    _private: [u8; 0],
}

#[repr(C)]
struct RawPacket {
    _private: [u8; 0],
}

#[repr(C, packed)]
struct RawPacketHeader {
    id: u32,
    protocol: u16,
    hook: u8,
}

type NativeCallback =
    unsafe extern "C" fn(*mut RawQueue, *mut c_void, *mut RawPacket, *mut c_void) -> c_int;

#[link(name = "netfilter_queue")]
unsafe extern "C" {
    fn nfq_open() -> *mut RawHandle;
    fn nfq_close(handle: *mut RawHandle) -> c_int;
    fn nfq_bind_pf(handle: *mut RawHandle, family: u16) -> c_int;
    fn nfq_create_queue(
        handle: *mut RawHandle,
        number: u16,
        callback: NativeCallback,
        data: *mut c_void,
    ) -> *mut RawQueue;
    fn nfq_destroy_queue(queue: *mut RawQueue) -> c_int;
    fn nfq_set_mode(queue: *mut RawQueue, mode: u8, range: u32) -> c_int;
    fn nfq_set_queue_maxlen(queue: *mut RawQueue, length: u32) -> c_int;
    fn nfq_set_queue_flags(queue: *mut RawQueue, mask: u32, flags: u32) -> c_int;
    fn nfq_fd(handle: *mut RawHandle) -> c_int;
    fn nfq_handle_packet(handle: *mut RawHandle, bytes: *mut c_char, length: c_int) -> c_int;
    fn nfq_get_msg_packet_hdr(packet: *mut RawPacket) -> *const RawPacketHeader;
    fn nfq_get_payload(packet: *mut RawPacket, bytes: *mut *mut u8) -> c_int;
    fn nfq_set_verdict(
        queue: *mut RawQueue,
        id: u32,
        verdict: u32,
        length: u32,
        bytes: *const u8,
    ) -> c_int;
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct QueueStats {
    pub callbacks: u64,
    pub valid_ids: u64,
    pub attempts: u64,
    pub accepted: u64,
    pub dropped: u64,
    pub failed: u64,
    // Reported separately as fallback_drop_packets in the run summary.
    #[serde(skip)]
    pub fallback_drops: u64,
    pub missing_ids: u64,
    pub processing_errors: u64,
    pub receive_errors: u64,
    pub overflow_errors: u64,
    pub close_errors: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct QueueConfig {
    pub queue_num: u32,
    pub enabled: bool,
    pub max_pending: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum NfqueueError {
    #[error("Inline requires explicit enable, queue0..65535 and positive capacity.")]
    InvalidConfiguration,
    #[error("Cannot open NFQUEUE handle.")]
    Open,
    #[error("Cannot bind NFQUEUE IPv4 protocol; check permissions.")]
    BindProtocol,
    #[error("Cannot bind NFQUEUE; check permissions or another listener.")]
    BindQueue,
    #[error("Cannot configure NFQUEUE copy/capacity/fail-open policy.")]
    ConfigureQueue,
    #[error("Cannot configure nonblocking NFQUEUE socket.")]
    Nonblocking,
    #[error("NFQUEUE requires an inspector and one run with positive limit.")]
    InvalidRun,
    #[error("NFQUEUE processing/verdict failed; no retry was performed.")]
    VerdictFailed,
    #[error("Cannot wait for NFQUEUE socket.")]
    Wait,
    #[error("NFQUEUE socket failed.")]
    SocketFailed,
    #[error("NFQUEUE receive failed or datagram exceeds bounded buffer.")]
    Receive,
    #[error("Invalid NFQUEUE netlink datagram.")]
    InvalidDatagram,
    #[error("Cannot dispatch NFQUEUE datagram.")]
    Dispatch,
    #[error("NFQUEUE inspection or publication panicked.")]
    CallbackPanicked,
}

type Fallible<T> = Result<T, Box<dyn Error>>;

#[derive(Clone, Copy)]
struct Hooks {
    context: *mut c_void,
    inspect: unsafe fn(*mut c_void, PacketEnvelope<'_>) -> Fallible<PacketResult>,
    after: unsafe fn(*mut c_void, Option<&PacketResult>, &InlineReceipt) -> Fallible<()>,
}

struct Callbacks<'a, T, I, A> {
    state: &'a mut T,
    inspect: I,
    after: A,
}

impl<T, I, A> Callbacks<'_, T, I, A>
where
    I: FnMut(&mut T, PacketEnvelope<'_>) -> Fallible<PacketResult>,
    A: FnMut(&mut T, Option<&PacketResult>, &InlineReceipt) -> Fallible<()>,
{
    fn hooks(&mut self) -> Hooks {
        Hooks {
            context: ptr::from_mut(self).cast(),
            inspect: Self::inspect_packet,
            after: Self::after_verdict,
        }
    }

    unsafe fn inspect_packet(
        context: *mut c_void,
        packet: PacketEnvelope<'_>,
    ) -> Fallible<PacketResult> {
        // SAFETY: The dispatcher supplies the original Callbacks pointer synchronously.
        let callback = unsafe { &mut *context.cast::<Self>() };
        (callback.inspect)(callback.state, packet)
    }

    unsafe fn after_verdict(
        context: *mut c_void,
        result: Option<&PacketResult>,
        receipt: &InlineReceipt,
    ) -> Fallible<()> {
        // SAFETY: The dispatcher supplies the original Callbacks pointer synchronously.
        let callback = unsafe { &mut *context.cast::<Self>() };
        (callback.after)(callback.state, result, receipt)
    }
}

#[derive(Default)]
struct CallbackState {
    hooks: Option<Hooks>,
    counters: QueueStats,
    failure: Option<Box<dyn Error>>,
    fatal: bool,
}

// The native queue retains this allocation's raw pointer between Rust calls.
// Keep ownership in that form until both native handles have been released.
struct CallbackOwner(NonNull<CallbackState>);

impl Default for CallbackOwner {
    fn default() -> Self {
        let state = Box::into_raw(Box::default());
        Self(NonNull::new(state).expect("a Box contains a non-null pointer"))
    }
}

impl Deref for CallbackOwner {
    type Target = CallbackState;

    fn deref(&self) -> &Self::Target {
        // SAFETY: Only explicit native dispatch or close may invoke a callback. Neither
        // occurs while this shared borrow remains, and the allocation is still owned here.
        unsafe { self.0.as_ref() }
    }
}

impl DerefMut for CallbackOwner {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: The exclusive owner performs dispatch or close only after this borrow ends.
        unsafe { self.0.as_mut() }
    }
}

impl Drop for CallbackOwner {
    fn drop(&mut self) {
        // SAFETY: This pointer came from Box::into_raw and the source has closed its handles.
        drop(unsafe { Box::from_raw(self.0.as_ptr()) });
    }
}

// libnetfilter_queue invokes this synchronously during dispatch and queue teardown.
unsafe extern "C" fn receive_callback(
    queue: *mut RawQueue,
    _: *mut c_void,
    packet: *mut RawPacket,
    context: *mut c_void,
) -> c_int {
    // SAFETY: The source owns the boxed callback state through destruction of both handles.
    let state = unsafe { &mut *context.cast::<CallbackState>() };
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: The native dispatcher supplies a live packet, queue and packet header if present.
        let header = unsafe { nfq_get_msg_packet_hdr(packet) };
        let id = if header.is_null() {
            None
        } else {
            // SAFETY: The packet ID is at the start of the packed native packet header.
            Some(u32::from_be(unsafe {
                (&raw const (*header).id).read_unaligned()
            }))
        };
        state.consume(
            id,
            receive_timestamp_us(),
            || {
                let mut bytes = ptr::null_mut();
                // SAFETY: The packet is alive until this native callback returns.
                let length = unsafe { nfq_get_payload(packet, &mut bytes) };
                if length < 0 || (length > 0 && bytes.is_null()) {
                    None
                } else if length == 0 {
                    Some(&[])
                } else {
                    // SAFETY: The native packet owns length readable bytes for this callback.
                    Some(unsafe { slice::from_raw_parts(bytes, length as usize) })
                }
            },
            |id, action| {
                let verdict = if action == QueueAction::Drop { 0 } else { 1 };
                // SAFETY: The queue belongs to this callback. The verdict carries no replacement bytes.
                unsafe { nfq_set_verdict(queue, id, verdict, 0, ptr::null()) >= 0 }
            },
        );
    }));
    if result.is_err() {
        state.fatal = true;
        state
            .failure
            .get_or_insert_with(|| NfqueueError::CallbackPanicked.into());
    }
    // Let libnetfilter_queue dispatch every valid ID already in the datagram.
    0
}

fn receive_timestamp_us() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(time) => i64::try_from(time.as_micros()).unwrap_or(i64::MAX),
        Err(error) => -i64::try_from(error.duration().as_micros()).unwrap_or(i64::MAX),
    }
}

/// Owns a single queue. Callback payloads borrow the current Netlink datagram only.
pub struct NfqueueSource {
    state: CallbackOwner,
    handle: Option<NonNull<RawHandle>>,
    queue: Option<NonNull<RawQueue>>,
    fd: c_int,
    ran: bool,
}

impl NfqueueSource {
    pub fn open(config: QueueConfig) -> Result<Self, NfqueueError> {
        if !config.enabled || config.max_pending == 0 || config.queue_num > u32::from(u16::MAX) {
            return Err(NfqueueError::InvalidConfiguration);
        }
        // SAFETY: The native function constructs a new owned handle or returns null.
        let handle = NonNull::new(unsafe { nfq_open() }).ok_or(NfqueueError::Open)?;
        let mut source = Self {
            state: CallbackOwner::default(),
            handle: Some(handle),
            queue: None,
            fd: -1,
            ran: false,
        };
        let handle = handle.as_ptr();
        // SAFETY: This source owns the open native handle.
        if unsafe { nfq_bind_pf(handle, libc::AF_INET as u16) } < 0 {
            return Err(NfqueueError::BindProtocol);
        }
        // SAFETY: The source keeps the boxed native callback context at a fixed address.
        let queue = unsafe {
            nfq_create_queue(
                handle,
                config.queue_num as u16,
                receive_callback,
                source.state.0.as_ptr().cast(),
            )
        };
        source.queue = Some(NonNull::new(queue).ok_or(NfqueueError::BindQueue)?);
        // SAFETY: This source owns the queue returned by the binding call above.
        let failed = unsafe {
            nfq_set_mode(queue, COPY_PACKET, COPY_RANGE) < 0
                || nfq_set_queue_maxlen(queue, config.max_pending) < 0
                || nfq_set_queue_flags(queue, FAIL_OPEN, 0) < 0
        };
        if failed {
            return Err(NfqueueError::ConfigureQueue);
        }
        // SAFETY: This source owns the handle and the descriptor inside it.
        source.fd = unsafe { nfq_fd(handle) };
        if source.fd < 0 {
            return Err(NfqueueError::Nonblocking);
        }
        // SAFETY: fcntl reads and writes flags on a descriptor owned by the native handle.
        let flags = unsafe { libc::fcntl(source.fd, libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(source.fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(NfqueueError::Nonblocking);
        }
        Ok(source)
    }

    pub fn run<T>(
        &mut self,
        state: &mut T,
        inspect: impl FnMut(&mut T, PacketEnvelope<'_>) -> Fallible<PacketResult>,
        after: impl FnMut(&mut T, Option<&PacketResult>, &InlineReceipt) -> Fallible<()>,
        mut stop: impl FnMut() -> Option<LiveStopReason>,
        limit: Option<u64>,
    ) -> Fallible<LiveStopReason> {
        self.run_with_tick(state, inspect, after, |_| stop(), limit)
    }

    pub fn run_with_tick<T>(
        &mut self,
        state: &mut T,
        inspect: impl FnMut(&mut T, PacketEnvelope<'_>) -> Fallible<PacketResult>,
        after: impl FnMut(&mut T, Option<&PacketResult>, &InlineReceipt) -> Fallible<()>,
        mut stop: impl FnMut(&mut T) -> Option<LiveStopReason>,
        limit: Option<u64>,
    ) -> Fallible<LiveStopReason> {
        let handle = self
            .handle
            .filter(|_| !self.ran && limit != Some(0))
            .ok_or(NfqueueError::InvalidRun)?;
        self.ran = true;
        let mut callbacks = Callbacks {
            state,
            inspect,
            after,
        };
        let mut buffer = vec![0_u8; RECEIVE_BYTES];
        loop {
            if let Some(error) = self.state.failure.take() {
                return Err(error);
            }
            if self.state.fatal {
                return Err(NfqueueError::VerdictFailed.into());
            }
            if let Some(reason) = stop(callbacks.state) {
                return Ok(reason);
            }
            if limit.is_some_and(|limit| self.state.counters.valid_ids >= limit) {
                return Ok(LiveStopReason::PacketLimit);
            }
            let Some(length) = self.receive(&mut buffer)? else {
                continue;
            };
            self.state.hooks = Some(callbacks.hooks());
            // SAFETY: The native dispatcher borrows the valid buffer and hooks synchronously.
            let result =
                unsafe { nfq_handle_packet(handle.as_ptr(), buffer.as_mut_ptr().cast(), length) };
            self.state.hooks = None;
            if result < 0 {
                return Err(self.receive_error(NfqueueError::Dispatch, None).into());
            }
        }
    }

    pub fn close(&mut self) -> bool {
        self.state.hooks = None;
        if let Some(queue) = self.queue.take() {
            // SAFETY: Queue ownership is taken exactly once while callback state is still alive.
            if unsafe { nfq_destroy_queue(queue.as_ptr()) } < 0 {
                self.state.counters.close_errors += 1;
            }
        }
        if let Some(handle) = self.handle.take() {
            // SAFETY: Handle ownership is taken exactly once, after destroying the queue.
            if unsafe { nfq_close(handle.as_ptr()) } < 0 {
                self.state.counters.close_errors += 1;
            }
        }
        !self.state.fatal && self.state.counters.close_errors == 0
    }

    pub fn stats(&self) -> QueueStats {
        self.state.counters
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Result<Option<c_int>, NfqueueError> {
        // SAFETY: MSG_PEEK|MSG_TRUNC asks for the size of the next datagram without a buffer.
        let needed = unsafe {
            libc::recv(
                self.fd,
                ptr::null_mut(),
                0,
                libc::MSG_PEEK | libc::MSG_TRUNC | libc::MSG_DONTWAIT,
            )
        };
        let error = (needed < 0)
            .then(|| io::Error::last_os_error().raw_os_error())
            .flatten();
        if retryable(error) {
            self.wait()?;
            return Ok(None);
        }
        if needed <= 0 || needed as usize > buffer.len() {
            return Err(self.receive_error(NfqueueError::Receive, error));
        }

        // SAFETY: Zero initializes the output layout, including libc's private padding.
        let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut payload = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_name = ptr::from_mut(&mut sender).cast();
        message.msg_namelen = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        message.msg_iov = &mut payload;
        message.msg_iovlen = 1;
        // SAFETY: The kernel is given writable references to the buffer, sender, and message.
        let count = unsafe { libc::recvmsg(self.fd, &mut message, libc::MSG_DONTWAIT) };
        let error = (count < 0)
            .then(|| io::Error::last_os_error().raw_os_error())
            .flatten();
        if retryable(error) {
            return Ok(None);
        }
        validate_datagram(count, buffer.len(), &message, &sender)
            .map(Some)
            .ok_or_else(|| self.receive_error(NfqueueError::InvalidDatagram, error))
    }

    fn wait(&mut self) -> Result<(), NfqueueError> {
        // SAFETY: The NFQUEUE handle owns the descriptor throughout this wait.
        let fd = unsafe { BorrowedFd::borrow_raw(self.fd) };
        let events = wait_readable(fd, WAIT_NANOSECONDS)
            .map_err(|_| self.receive_error(NfqueueError::Wait, None))?;
        if events.intersects(FAILED_EVENTS) {
            let mut error = 0;
            let mut length = size_of::<c_int>() as libc::socklen_t;
            // SAFETY: getsockopt may write at most one c_int into error.
            let socket_error = if events.contains(PollFlags::POLLERR)
                && unsafe {
                    libc::getsockopt(
                        self.fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        ptr::from_mut(&mut error).cast(),
                        &mut length,
                    )
                } == 0
            {
                Some(error)
            } else {
                None
            };
            return Err(self.receive_error(NfqueueError::SocketFailed, socket_error));
        }
        Ok(())
    }

    fn receive_error(&mut self, error: NfqueueError, errno: Option<c_int>) -> NfqueueError {
        self.state.counters.receive_errors += 1;
        self.state.counters.overflow_errors += u64::from(errno == Some(libc::ENOBUFS));
        error
    }
}

fn validate_datagram(
    count: isize,
    capacity: usize,
    message: &libc::msghdr,
    sender: &libc::sockaddr_nl,
) -> Option<c_int> {
    if count <= 0
        || count as usize > capacity
        || message.msg_flags & libc::MSG_TRUNC != 0
        || message.msg_namelen as usize != size_of::<libc::sockaddr_nl>()
        || sender.nl_family != libc::AF_NETLINK as libc::sa_family_t
        || sender.nl_pid != 0
    {
        return None;
    }
    c_int::try_from(count).ok()
}

fn retryable(error: Option<c_int>) -> bool {
    error.is_some_and(|error| {
        error == libc::EAGAIN || error == libc::EWOULDBLOCK || error == libc::EINTR
    })
}

impl Drop for NfqueueSource {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_receive_requires_an_untruncated_kernel_datagram() {
        // SAFETY: These are initialized input/output structs describing a synthetic receive.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        message.msg_namelen = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        assert_eq!(validate_datagram(32, 32, &message, &address), Some(32));
        assert_eq!(validate_datagram(33, 32, &message, &address), None);
        assert_eq!(validate_datagram(0, 32, &message, &address), None);
        address.nl_pid = 9;
        assert_eq!(validate_datagram(32, 32, &message, &address), None);
        address.nl_pid = 0;
        message.msg_flags = libc::MSG_TRUNC;
        assert_eq!(validate_datagram(32, 32, &message, &address), None);
        message.msg_flags = 0;
        message.msg_namelen -= 1;
        assert_eq!(validate_datagram(32, 32, &message, &address), None);
    }

    #[test]
    fn receive_errors_count_enobufs_without_conflating_other_failures() {
        let mut source = NfqueueSource {
            state: CallbackOwner::default(),
            handle: None,
            queue: None,
            fd: -1,
            ran: false,
        };
        source.receive_error(NfqueueError::Receive, Some(libc::ENOBUFS));
        source.receive_error(NfqueueError::Dispatch, None);
        assert_eq!(source.stats().receive_errors, 2);
        assert_eq!(source.stats().overflow_errors, 1);
        assert_eq!(source.stats().attempts, 0);
    }
}
