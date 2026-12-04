use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use miniips::live::{LiveCapture, LiveCaptureError, LiveStopReason, RunSignals};

#[test]
fn rejects_invalid_interface_and_count_before_opening_capture() {
    for (name, limit) in [
        (&b""[..], None),
        (&b"abcdefghijklmnop"[..], None),
        (&b"lo\0extra"[..], None),
        (&b"lo"[..], Some(0)),
    ] {
        assert!(matches!(
            LiveCapture::open(OsStr::from_bytes(name), limit),
            Err(LiveCaptureError::InvalidConfig)
        ));
    }
}

#[test]
fn live_signals_remember_the_first_signal_and_release_the_handler() {
    let signals = RunSignals::install().expect("install live signal handlers");
    assert_eq!(signals.stop_reason(), None);
    assert!(RunSignals::install().is_err());
    // SAFETY: The guard installed handlers for both signals before raising them.
    unsafe {
        assert_eq!(libc::raise(libc::SIGTERM), 0);
        assert_eq!(libc::raise(libc::SIGINT), 0);
    }
    assert_eq!(signals.stop_reason(), Some(LiveStopReason::Sigterm));
    drop(signals);
    let replacement = RunSignals::install().expect("reinstall live signal handlers");
    assert_eq!(replacement.stop_reason(), None);
    // SAFETY: The replacement guard installed the SIGINT handler.
    assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
    assert_eq!(replacement.stop_reason(), Some(LiveStopReason::Sigint));
}
