use miniips::nfqueue::{NfqueueError, NfqueueSource, QueueConfig};

#[test]
fn unsafe_and_invalid_configuration_never_opens_a_queue() {
    for config in [
        QueueConfig {
            queue_num: 0,
            enabled: false,
            max_pending: 1024,
        },
        QueueConfig {
            queue_num: 65_536,
            enabled: true,
            max_pending: 1024,
        },
        QueueConfig {
            queue_num: 0,
            enabled: true,
            max_pending: 0,
        },
    ] {
        assert!(matches!(
            NfqueueSource::open(config),
            Err(NfqueueError::InvalidConfiguration)
        ));
    }
}
