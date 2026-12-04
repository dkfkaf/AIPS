# PcapPlusPlus Offline Parser Implementation Plan

**Goal** Try PcapPlusPlus in the C++ engine's recorded-file mode with the existing IPv4/TCP/UDP acceptance policy.

**Architecture** Keep packet capture in the existing libpcap file reader. Select a C++ packet parser in the offline CLI. Both parsers share header validation and return the same normalized metadata and borrowed payload to the engine.

**Tech stack** C++20, CMake, GTest, PcapPlusPlus Packet++.

**Spec** [Project specification](../../../PROJECT_SPEC.md), [PcapPlusPlus API](https://pcapplusplus.github.io/api-docs/v26.07/).

- [x] Add tests for offline parser selection, unsupported build/mode errors, and equality of TCP/UDP metadata and parse errors.
- [x] Add the optional Packet++ adapter and its explicit CMake dependency. Confirm the ordinary build works with no PcapPlusPlus package.
- [x] Verify enabled and disabled builds. Compare native and Packet++ output and runtime on the same existing offline sample. Record scope, provenance, and measured differences.

## Replacement

The user clarified the required outcome on 2026-11-28. Every engine input uses the PcapPlusPlus decoder through `parse_packet`.

- [x] Verify the CLI rejects the old parser selector and preserves the ordinary offline command.
- [x] Consolidate on PcapPlusPlus, preserve the bounded input checks, and provision the required dependency in CI.
- [x] Build, run the parser and engine tests, and compare the replacement's offline output with the recorded reference.
