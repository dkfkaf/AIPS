//! Select and submit one verdict per valid packet ID before publishing its receipt.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::{CallbackState, Fallible, NfqueueError, QueueStats};
use crate::engine::PacketResult;
use crate::packet::{PacketEnvelope, PacketLayer};
use crate::rules::DetectionAction;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueAction {
    Accept,
    Drop,
}

impl QueueAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "allow",
            Self::Drop => "drop",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerdictReason {
    Decision,
    ParseAccept,
    ProcessingError,
    MissingPayload,
    Shutdown,
}

impl VerdictReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Decision => "rules",
            Self::ParseAccept => "parse_error_accept",
            Self::ProcessingError => "processing_error_drop",
            Self::MissingPayload => "missing_payload_drop",
            Self::Shutdown => "shutdown_drop",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InlineReceipt {
    pub id: u32,
    pub delivery_number: u64,
    pub received_at_us: i64,
    pub action: QueueAction,
    pub reason: VerdictReason,
    pub attempted: bool,
    pub sent: bool,
    pub fallback: bool,
}

impl CallbackState {
    pub(super) fn consume<'a>(
        &mut self,
        id: Option<u32>,
        timestamp: i64,
        payload: impl FnOnce() -> Option<&'a [u8]>,
        send: impl FnMut(u32, QueueAction) -> bool,
    ) {
        self.counters.callbacks += 1;
        let Some(id) = id else {
            self.counters.missing_ids += 1;
            self.fatal = true;
            return;
        };
        let mut verdict = VerdictGuard::new(
            id,
            self.counters.callbacks,
            timestamp,
            &mut self.counters,
            send,
        );
        let mut result = None;
        let active = self.hooks.filter(|_| !self.fatal);
        let payload = active.and_then(|_| payload());
        match (active, payload) {
            (None, _) => {
                verdict.submit(QueueAction::Drop, VerdictReason::Shutdown);
            }
            (Some(hooks), Some(bytes)) => {
                let packet = PacketEnvelope {
                    bytes,
                    original_length: bytes.len() as u32,
                    captured_at_us: timestamp,
                    layer: PacketLayer::Ipv4,
                };
                let inspect = catch_unwind(AssertUnwindSafe(|| {
                    // SAFETY: The hooks point to the caller while the datagram is dispatched.
                    unsafe { (hooks.inspect)(hooks.context, packet) }
                }));
                match contain_panic(inspect) {
                    Ok(inspected) => {
                        let (action, reason) = inspection_verdict(&inspected);
                        if inspected.processing_error.is_some() {
                            verdict.counters.processing_errors += 1;
                            self.fatal = true;
                        }
                        verdict.submit(action, reason);
                        result = Some(inspected);
                    }
                    Err(error) => {
                        verdict.counters.processing_errors += 1;
                        self.fatal = true;
                        self.failure.get_or_insert(error);
                        verdict.submit(QueueAction::Drop, VerdictReason::ProcessingError);
                    }
                }
            }
            (Some(_), None) => {
                verdict.counters.processing_errors += 1;
                self.fatal = true;
                verdict.submit(QueueAction::Drop, VerdictReason::MissingPayload);
            }
        }
        self.fatal |= !verdict.receipt.sent;
        if let Some(hooks) = self.hooks {
            let after = catch_unwind(AssertUnwindSafe(|| {
                // SAFETY: The caller still owns the hooks while this verdict is published.
                unsafe { (hooks.after)(hooks.context, result.as_ref(), &verdict.receipt) }
            }));
            if let Err(error) = contain_panic(after) {
                self.fatal = true;
                self.failure.get_or_insert(error);
            }
        }
    }
}

fn contain_panic<T>(result: std::thread::Result<Fallible<T>>) -> Fallible<T> {
    result.unwrap_or_else(|_| Err(NfqueueError::CallbackPanicked.into()))
}

fn inspection_verdict(result: &PacketResult) -> (QueueAction, VerdictReason) {
    if result.processing_error.is_some() {
        (QueueAction::Drop, VerdictReason::ProcessingError)
    } else if result.parse_error.is_some() {
        (QueueAction::Accept, VerdictReason::ParseAccept)
    } else {
        let drop = result
            .decision
            .as_ref()
            .is_some_and(|decision| decision.action == DetectionAction::Drop);
        let action = if drop {
            QueueAction::Drop
        } else {
            QueueAction::Accept
        };
        (action, VerdictReason::Decision)
    }
}

/// A valid packet ID stays pending until its first submission attempt.
struct VerdictGuard<'a, S: FnMut(u32, QueueAction) -> bool> {
    receipt: InlineReceipt,
    counters: &'a mut QueueStats,
    send: S,
}

impl<'a, S: FnMut(u32, QueueAction) -> bool> VerdictGuard<'a, S> {
    fn new(id: u32, number: u64, at: i64, counters: &'a mut QueueStats, send: S) -> Self {
        counters.valid_ids += 1;
        Self {
            receipt: InlineReceipt {
                id,
                delivery_number: number,
                received_at_us: at,
                action: QueueAction::Accept,
                reason: VerdictReason::Decision,
                attempted: false,
                sent: false,
                fallback: false,
            },
            counters,
            send,
        }
    }

    fn submit(&mut self, action: QueueAction, reason: VerdictReason) -> bool {
        if self.receipt.attempted {
            return self.receipt.sent;
        }
        self.receipt.attempted = true;
        self.receipt.action = action;
        self.receipt.reason = reason;
        self.receipt.fallback =
            !matches!(reason, VerdictReason::Decision | VerdictReason::ParseAccept);
        self.counters.attempts += 1;
        self.receipt.sent = (self.send)(self.receipt.id, action);
        if !self.receipt.sent {
            self.counters.failed += 1;
        } else if action == QueueAction::Accept {
            self.counters.accepted += 1;
        } else {
            self.counters.dropped += 1;
            self.counters.fallback_drops += u64::from(self.receipt.fallback);
        }
        self.receipt.sent
    }
}

impl<S: FnMut(u32, QueueAction) -> bool> Drop for VerdictGuard<'_, S> {
    fn drop(&mut self) {
        if !self.receipt.attempted {
            self.submit(QueueAction::Drop, VerdictReason::Shutdown);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;
    use crate::engine::{Engine, EngineConfig};
    use crate::flow::FlowTableConfig;
    use crate::nfqueue::Callbacks;

    #[test]
    fn a_valid_id_is_attempted_once_even_when_delivery_fails() {
        let mut counters = QueueStats::default();
        let mut sent = Vec::new();
        {
            let mut verdict = VerdictGuard::new(0, 1, 1, &mut counters, |id, action| {
                sent.push((id, action));
                false
            });
            assert!(!verdict.submit(QueueAction::Accept, VerdictReason::Decision));
            assert!(!verdict.submit(QueueAction::Drop, VerdictReason::Shutdown));
            assert!(verdict.receipt.attempted);
            assert!(!verdict.receipt.sent);
        }
        assert_eq!(sent, [(0, QueueAction::Accept)]);
        assert_eq!(
            (counters.valid_ids, counters.attempts, counters.failed),
            (1, 1, 1)
        );
        assert_eq!(counters.accepted + counters.dropped, 0);
    }

    #[test]
    fn abandoned_obligation_sends_one_fail_closed_verdict() {
        let mut counters = QueueStats::default();
        let mut sent = Vec::new();
        let verdict = VerdictGuard::new(60, 1, 1, &mut counters, |id, action| {
            sent.push((id, action));
            true
        });
        drop(verdict);
        assert_eq!(sent, [(60, QueueAction::Drop)]);
        assert_eq!(counters.valid_ids, 1);
        assert_eq!(counters.attempts, counters.dropped);
        assert_eq!(counters.fallback_drops, 1);
    }

    #[test]
    fn publication_failure_occurs_after_verdict_and_leaves_following_id_guarded() {
        let mut engine = Engine::new(
            EngineConfig {
                flows: FlowTableConfig {
                    max_entries: 4,
                    idle_timeout_us: 1_000_000,
                },
                tcp_stream_bytes: 64,
                tcp_memory_bytes: 1024,
                rule_state_bytes: 64,
            },
            None,
        )
        .unwrap();
        let mut receipts = Vec::new();
        let mut hooks = Callbacks {
            state: &mut engine,
            inspect: Engine::inspect,
            after: |_: &mut Engine,
                    result: Option<&PacketResult>,
                    receipt: &InlineReceipt|
             -> Fallible<()> {
                assert!(receipt.attempted);
                receipts.push((result.is_some(), *receipt));
                if result.is_some() {
                    Err(io::Error::other("output unavailable").into())
                } else {
                    Ok(())
                }
            },
        };
        let mut state = CallbackState {
            hooks: Some(hooks.hooks()),
            ..CallbackState::default()
        };
        let mut sent = Vec::new();
        for id in [15, 16] {
            state.consume(
                Some(id),
                1,
                || Some(&[]),
                |id, action| {
                    sent.push((id, action));
                    true
                },
            );
        }
        state.hooks = None;
        assert_eq!(sent, [(15, QueueAction::Accept), (16, QueueAction::Drop)]);
        assert_eq!(receipts[0].1.reason, VerdictReason::ParseAccept);
        assert_eq!(receipts[1].1.reason, VerdictReason::Shutdown);
        assert!(!receipts[1].0);
        assert!(state.failure.is_some());
        assert_eq!(state.counters.attempts, 2);
        assert_eq!(state.counters.processing_errors, 0);
    }
}
