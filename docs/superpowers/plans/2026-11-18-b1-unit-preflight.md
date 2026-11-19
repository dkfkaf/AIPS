# Flow Feature unittest Preflight Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans inline; one fresh final reviewer, one Important/Critical fix pass, no rereview. The user authorized unittest execution of the discussed synthetic test design.

**Goal:** prove candidate16-feature arithmetic on hand-authored metadata without claiming B0/B1 acceptance.
**Architecture:** pure single-Flow reference + frozen output; unittest fixed expected vectors; no PCAP parser, actual label join or engine changes.
**Tech Stack:** Python3 standard library, unittest, existing WSL Python3.12.
**Spec:** docs/superpowers/specs/2026-11-18-b1-unit-preflight-design.md.

## Global Constraints

- Keep current dirty checkout and existing B0 artifacts; no commit/push/worktree creation.
- This user instruction authorizes limited synthetic unittest preparation ahead of B0 only. B0 and B1 remain incomplete.
- Source feature order from PROJECT_SPEC8.1; rate epsilon1e-6s; idle boundary120000000µs.
- Existing C++ engine, rules, A8 and B0 evidence remain unchanged; no datasets, network traffic, training or PCAP parser.

## Review Focus

- First observation defines direction, independent of endpoint sort or client role.
- Reversed timestamps and repeated packets keep the documented IAT/sample/count policy.
- Zero-duration and microsecond cases stay finite with correct units.
- Mixed Flow/protocol/idle boundary and invalid metadata cannot silently yield eligible features.
- Frozen prefix snapshots cannot contain later packets or labels; prepared work cannot be reported as B0/B1 or C2 complete.

## Task1: candidate calculator and fixed-oracle unittest

Files: tools/flow_feature_preflight.py, tests/test_flow_feature_preflight.py.
Interface: PacketMetadata(captured_at_us, source_ip, source_port, destination_ip, destination_port, protocol, ip_total_length, tcp_flags=None); extract_features(Iterable[PacketMetadata]) → FeatureVector(schema_version, values); FEATURE_NAMES constant; FeatureVector.as_dict().

- [x] Run baseline `python3 -m unittest discover -s tests -p 'test_*.py'` →18 pass. Wrapper metadata filename collision preserved baseline snapshot; report suffix corrected.
- [x] Write handcalculated basic16vector and boundary/invalid/prefix tests; run RED missing module (existing18 pass, new importerror1).
- [x] Implement only the defined candidate metadata calculator; run all tests GREEN38 (20new+18existing). Integers exact, floats absolute1e-9/relative1e-12 in numeric comparisons.

## Task2: evidence and documentation

Files: docs/b1-unit-preflight.md, docs/b1-unit-preflight-validation-2026-11-18.json; update README/IMPLEMENTATION_PLAN/design-decisions/known-limitations/test-plan with limited user authorization and actual counts.

- [x] Record baseline/RED/GREEN/compile and preservedA8source85/B0 artifacts6; no false real-PCAP/C2 claims.
- [x] One fresh read-only final review: Critical0/Important1/Minor2. Recorded test-ID defect independently RED1→GREEN1,38IDs match; minor2 deferred, no rereview.
- [x] Verify final hashes/links/diff; report38 passed tests and unfinished actual-data gates. Evidence records final measured counts.
