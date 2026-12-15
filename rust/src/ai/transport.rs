//! One blocking worker, one outstanding exchange on the wire. No engine access.
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::{
    ffi::OsStrExt,
    fs::{FileTypeExt, MetadataExt},
    net::UnixStream,
};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant};

use crate::ai_protocol::{
    MAX_FRAME, MAX_PENDING, Request, Response, TIMEOUT_MS, parse_request, parse_response,
};

const TIMEOUT: Duration = Duration::from_millis(TIMEOUT_MS);

fn connect(path: &Path) -> io::Result<UnixStream> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let dir = parent.symlink_metadata()?;
    let file = path.symlink_metadata()?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if !dir.is_dir()
        || parent.canonicalize()? != parent
        || dir.mode() & 0o7777 != 0o700
        || !file.file_type().is_socket()
        || file.mode() & 0o7777 != 0o600
        || dir.uid() != file.uid()
        || (uid != 0 && uid != file.uid())
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Linux AF_UNIX connect may otherwise wait indefinitely on a full accept queue.
    // SAFETY: sockaddr_un is plain integer storage. Copy only a bounded, NUL-free pathname.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as _;
    let name = path.as_os_str().as_bytes();
    if name.len() >= addr.sun_path.len() || name.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (dest, src) in addr.sun_path.iter_mut().zip(name) {
        *dest = *src as _;
    }
    // SAFETY: no borrowed descriptors. A successful fd is immediately owned by the stream.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh, uniquely owned Unix stream socket.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // SAFETY: addr lives through connect and contains a terminated pathname.
    if unsafe {
        libc::connect(
            fd,
            std::ptr::from_ref(&addr).cast(),
            std::mem::size_of_val(&addr) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut peer = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of_val(&peer) as libc::socklen_t;
    // SAFETY: fd is still owned by stream. The kernel writes at most size bytes to peer.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut peer).cast(),
            &mut size,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if size as usize != std::mem::size_of_val(&peer) || peer.uid != dir.uid() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

fn remaining(start: Instant) -> io::Result<Duration> {
    TIMEOUT
        .checked_sub(start.elapsed())
        .filter(|d| !d.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

fn exchange(stream: &mut UnixStream, start: Instant, request: &Request) -> io::Result<Response> {
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    parse_request(&line).map_err(|_| io::ErrorKind::InvalidInput)?;
    stream.set_write_timeout(Some(remaining(start)?))?;
    stream.write_all(&line)?;
    let mut buf = [0; MAX_FRAME];
    let mut used = 0;
    while used < MAX_FRAME {
        stream.set_read_timeout(Some(remaining(start)?))?;
        let n = stream.read(&mut buf[used..])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        used += n;
        if buf[used - n..used].contains(&b'\n') {
            let reply =
                parse_response(&buf[..used], request).map_err(|_| io::ErrorKind::InvalidData)?;
            remaining(start)?;
            return Ok(reply);
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

pub(super) struct Reply {
    pub flow_id: u64,
    pub outcome: Result<Response, &'static str>,
    pub elapsed_us: u64,
}

pub(super) struct Worker {
    pub requests: SyncSender<(u64, Request)>,
    pub replies: Receiver<Reply>,
}

impl Worker {
    pub fn start(path: PathBuf) -> io::Result<Self> {
        let (requests, rx) = mpsc::sync_channel(MAX_PENDING);
        let (tx, replies) = mpsc::sync_channel(MAX_PENDING);
        std::thread::Builder::new()
            .name("ai-uds".into())
            .spawn(move || {
                let mut connection = None;
                let mut last = Instant::now();
                for (flow_id, request) in rx {
                    let start = Instant::now();
                    let outcome = (|| {
                        if connection.is_none() || last.elapsed() >= Duration::from_secs(25) {
                            connection = Some(connect(&path)?);
                        }
                        exchange(connection.as_mut().unwrap(), start, &request)
                    })()
                    .map_err(|error: io::Error| {
                        connection = None;
                        match error.kind() {
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "timeout",
                            io::ErrorKind::InvalidInput => "invalid_features",
                            io::ErrorKind::InvalidData => "invalid_response",
                            _ => "unavailable",
                        }
                    });
                    last = Instant::now();
                    let elapsed_us = start.elapsed().as_micros() as u64;
                    if tx
                        .send(Reply {
                            flow_id,
                            outcome,
                            elapsed_us,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self { requests, replies })
    }
}
