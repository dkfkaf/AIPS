use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use miniips::capture::{CaptureError, OfflineCapture};
use miniips::packet::PacketLayer;

const PCAP_MICROSECONDS: u32 = 0xa1b2_c3d4;
const PCAP_NANOSECONDS: u32 = 0xa1b2_3c4d;
const ETHERNET: u32 = 1;

struct CaptureFixture {
    path: PathBuf,
}

impl CaptureFixture {
    fn new(contents: &[u8]) -> Self {
        Self::with_name(OsStr::new("fixture.pcap"), contents)
    }

    fn with_name(name: &OsStr, contents: &[u8]) -> Self {
        static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "miniips-rust-capture-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        let path = directory.join(name);
        fs::write(&path, contents).unwrap();
        Self { path }
    }
}

impl Drop for CaptureFixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(self.path.parent().unwrap());
    }
}

fn push_words(contents: &mut Vec<u8>, words: &[u32]) {
    contents.extend(words.iter().flat_map(|word| word.to_le_bytes()));
}

fn pcap(magic: u32, snapshot_bytes: u32, link_type: u32) -> Vec<u8> {
    let mut contents = Vec::new();
    push_words(
        &mut contents,
        &[magic, 0x0004_0002, 0, 0, snapshot_bytes, link_type],
    );
    contents
}

fn record(contents: &mut Vec<u8>, fractional: u32, original_length: u32, bytes: &[u8]) {
    push_words(
        contents,
        &[1, fractional, bytes.len() as u32, original_length],
    );
    contents.extend_from_slice(bytes);
}

fn pcapng(snapshot_bytes: u32) -> Vec<u8> {
    let mut contents = Vec::new();
    // Section Header Block.
    push_words(
        &mut contents,
        &[0x0a0d_0d0a, 28, 0x1a2b_3c4d, 1, u32::MAX, u32::MAX, 28],
    );
    // Ethernet Interface Description Block with timestamps in nanoseconds.
    push_words(
        &mut contents,
        &[1, 32, ETHERNET, snapshot_bytes, 0x0001_0009, 9, 0, 32],
    );
    // Enhanced Packet Block with time 1.250000999 seconds and four captured bytes.
    push_words(&mut contents, &[6, 36, 0, 0, 1_250_000_999, 4, 60]);
    contents.extend_from_slice(&[1, 2, 3, 4]);
    push_words(&mut contents, &[36]);
    contents
}
#[test]
fn reads_each_record_with_captured_and_original_lengths() {
    let mut contents = pcap(PCAP_MICROSECONDS, 262_144, ETHERNET);
    record(&mut contents, 250_000, 60, &[1, 2, 3]);
    record(&mut contents, 500_000, 12, &[]);
    let fixture = CaptureFixture::new(&contents);
    let mut capture = OfflineCapture::open(&fixture.path).unwrap();

    let packet = capture.next_packet().unwrap().unwrap();
    assert_eq!(packet.bytes, &[1, 2, 3]);
    assert_eq!(packet.original_length, 60);
    assert_eq!(packet.captured_at_us, 1_250_000);
    assert!(matches!(packet.layer, PacketLayer::Ethernet));

    let packet = capture.next_packet().unwrap().unwrap();
    assert!(packet.bytes.is_empty());
    assert_eq!(packet.original_length, 12);
    assert_eq!(packet.captured_at_us, 1_500_000);
    assert!(capture.next_packet().unwrap().is_none());
}

#[test]
fn accepts_a_capture_without_records() {
    let fixture = CaptureFixture::new(&pcap(PCAP_MICROSECONDS, 64, ETHERNET));
    let mut capture = OfflineCapture::open(&fixture.path).unwrap();

    assert!(capture.next_packet().unwrap().is_none());
}

#[test]
fn differentiates_truncated_records_from_end_of_file() {
    let mut contents = pcap(PCAP_MICROSECONDS, 64, ETHERNET);
    record(&mut contents, 1, 4, &[1, 2, 3, 4]);
    contents.pop();
    let fixture = CaptureFixture::new(&contents);
    let mut capture = OfflineCapture::open(&fixture.path).unwrap();

    assert!(matches!(capture.next_packet(), Err(CaptureError::Read(_))));
}

#[test]
fn reports_unreadable_capture_files() {
    let fixture = CaptureFixture::new(&pcap(PCAP_MICROSECONDS, 64, ETHERNET)[..10]);
    assert!(matches!(
        OfflineCapture::open(&fixture.path),
        Err(CaptureError::Open(_))
    ));

    let missing = fixture.path.with_file_name("missing.pcap");
    assert!(matches!(
        OfflineCapture::open(&missing),
        Err(CaptureError::Open(_))
    ));
}

#[test]
fn rejects_non_ethernet_captures() {
    let fixture = CaptureFixture::new(&pcap(PCAP_MICROSECONDS, 64, 101));

    assert!(matches!(
        OfflineCapture::open(&fixture.path),
        Err(CaptureError::UnsupportedLinkType)
    ));
}

#[test]
fn rejects_snapshots_over_the_configured_limit() {
    let fixture = CaptureFixture::new(&pcap(PCAP_MICROSECONDS, 262_145, ETHERNET));

    assert!(matches!(
        OfflineCapture::open(&fixture.path),
        Err(CaptureError::SnapshotLength)
    ));
}

#[test]
fn reads_pcapng_by_content_and_rejects_a_damaged_block() {
    let mut contents = pcapng(64);
    let fixture = CaptureFixture::new(&contents);
    let mut capture = OfflineCapture::open(&fixture.path).unwrap();
    let packet = capture.next_packet().unwrap().unwrap();

    assert_eq!(packet.bytes, &[1, 2, 3, 4]);
    assert_eq!(packet.original_length, 60);
    assert_eq!(packet.captured_at_us, 1_250_000);
    assert!(matches!(packet.layer, PacketLayer::Ethernet));
    assert!(capture.next_packet().unwrap().is_none());

    contents.pop();
    let damaged = CaptureFixture::new(&contents);
    let mut capture = OfflineCapture::open(&damaged.path).unwrap();
    assert!(matches!(capture.next_packet(), Err(CaptureError::Read(_))));
}

#[test]
fn converts_nanosecond_pcap_timestamps_to_whole_microseconds() {
    let mut contents = pcap(PCAP_NANOSECONDS, 64, ETHERNET);
    record(&mut contents, 250_000_999, 4, &[1, 2, 3, 4]);
    let fixture = CaptureFixture::new(&contents);

    let mut capture = OfflineCapture::open(&fixture.path).unwrap();
    let packet = capture.next_packet().unwrap().unwrap();
    assert_eq!(packet.captured_at_us, 1_250_000);
}

#[test]
fn rejects_out_of_range_microsecond_fields() {
    let mut contents = pcap(PCAP_MICROSECONDS, 64, ETHERNET);
    record(&mut contents, 1_000_000, 4, &[1, 2, 3, 4]);
    let fixture = CaptureFixture::new(&contents);
    let mut capture = OfflineCapture::open(&fixture.path).unwrap();

    assert!(matches!(
        capture.next_packet(),
        Err(CaptureError::InvalidTimestamp)
    ));
}

#[test]
fn opens_filenames_with_non_utf8_bytes() {
    let fixture = CaptureFixture::with_name(
        OsStr::from_bytes(b"capture-\xff.pcap"),
        &pcap(PCAP_MICROSECONDS, 64, ETHERNET),
    );

    let mut capture = OfflineCapture::open(&fixture.path).unwrap();
    assert!(capture.next_packet().unwrap().is_none());
}

#[test]
fn rejects_stdin_empty_and_nul_paths() {
    for name in ["-", "", "fixture.pcap\0suffix"] {
        assert!(matches!(
            OfflineCapture::open(Path::new(name)),
            Err(CaptureError::InvalidPath)
        ));
    }
}

#[test]
fn rejects_a_pcapng_record_larger_than_its_snapshot() {
    let fixture = CaptureFixture::new(&pcapng(3));
    let mut capture = OfflineCapture::open(&fixture.path).unwrap();

    assert!(matches!(
        capture.next_packet(),
        Err(CaptureError::Read(_) | CaptureError::RecordLength)
    ));
}
