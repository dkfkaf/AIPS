//! Shared Linux wait for a selectable capture or queue descriptor.

use std::os::fd::BorrowedFd;

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, ppoll};
use nix::sys::time::TimeSpec;

pub(crate) const FAILED_EVENTS: PollFlags = PollFlags::POLLERR
    .union(PollFlags::POLLHUP)
    .union(PollFlags::POLLNVAL);

pub(crate) fn wait_readable(fd: BorrowedFd<'_>, timeout_ns: i64) -> Result<PollFlags, Errno> {
    let mut descriptors = [PollFd::new(fd, PollFlags::POLLIN)];
    let timeout = TimeSpec::new(0, timeout_ns);
    match ppoll(&mut descriptors, Some(timeout), None) {
        Ok(0) | Err(Errno::EINTR) => Ok(PollFlags::empty()),
        Ok(_) => descriptors[0].revents().ok_or(Errno::EIO),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    use nix::poll::PollFlags;

    use super::{FAILED_EVENTS, wait_readable};

    #[test]
    fn reports_idle_readiness_and_peer_hangup() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        assert!(wait_readable(reader.as_fd(), 0).unwrap().is_empty());

        writer.write_all(b"x").unwrap();
        let events = wait_readable(reader.as_fd(), 0).unwrap();
        assert!(events.contains(PollFlags::POLLIN));
        assert!(!events.intersects(FAILED_EVENTS));

        drop(writer);
        let events = wait_readable(reader.as_fd(), 0).unwrap();
        assert!(events.contains(PollFlags::POLLHUP));
        assert!(events.intersects(FAILED_EVENTS));
    }
}
