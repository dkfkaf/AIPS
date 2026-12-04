# Extend PcapPlusPlus use in AIPS

**Goal** Use the pinned Packet++ and Pcap++ libraries for the capture and packet utilities that match AIPS behavior.

**Scope** The user confirmed that replacements must preserve existing packet decisions, flow identity, capture error status, timestamps, and Flow-v1 output.

- [x] Build Pcap++ 26.07 from the pinned upstream commit with libpcap support.
- [x] Evaluate file and live readers against the current error, length, idle shutdown, and statistics contracts. Keep libpcap ownership where the device APIs omit required information.
- [x] Replace both IPv4 text converters and use the Pcap++ writers for regular test captures. Preserve the independent invalid-input fixtures.
- [x] Evaluate B0/B1 metadata and interval tools. Their existing TShark field, timestamp, and file metadata contracts determine which tools remain in use.
- [x] Evaluate TCP reassembly. Retain the per-packet byte attribution used by the existing verdict path.
- [x] Run the full C++ and Python tests and compare the generated fixtures and offline output with the previous build.
