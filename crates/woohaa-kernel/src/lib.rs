//! Runtime Kernel：单 writer 锁、bootId fencing、Rollout JSONL 账本与 SQLite 索引。

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use woohaa_protocol::EventEnvelope;

pub struct RuntimeKernel {
    pub state_dir: PathBuf,
    pub boot_id: String,
    next_cursor: AtomicU64,
}

impl RuntimeKernel {
    pub fn new(state_dir: PathBuf, boot_id: impl Into<String>) -> Self {
        Self {
            state_dir,
            boot_id: boot_id.into(),
            next_cursor: AtomicU64::new(1),
        }
    }

    pub fn next_event(
        &self,
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        event_type: impl Into<String>,
        payload_json: impl Into<String>,
    ) -> EventEnvelope {
        let cursor = self.next_cursor.fetch_add(1, Ordering::SeqCst);
        EventEnvelope {
            session_id: session_id.into(),
            turn_id: turn_id.into(),
            cursor,
            boot_id: self.boot_id.clone(),
            event_type: event_type.into(),
            payload_json: payload_json.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_monotonic_cursors() {
        let kernel = RuntimeKernel::new(PathBuf::from("/tmp/woohaa3-cli-test"), "boot-test");
        let e1 = kernel.next_event("s1", "t1", "accepted", "{}");
        let e2 = kernel.next_event("s1", "t1", "completed", "{}");
        assert_eq!(e1.cursor, 1);
        assert_eq!(e2.cursor, 2);
        assert_eq!(e2.boot_id, "boot-test");
    }
}
