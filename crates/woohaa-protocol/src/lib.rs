//! 主仓 ⇄ woohaa3-cli 共享协议定义（JSON-RPC / 事件游标 / 任务身份）。

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnKind {
    Agent,
    Generation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventEnvelope {
    pub session_id: String,
    pub turn_id: String,
    pub cursor: u64,
    pub boot_id: String,
    pub event_type: String,
    pub payload_json: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_event_envelope() {
        let ev = EventEnvelope {
            session_id: "s-1".into(),
            turn_id: "t-1".into(),
            cursor: 1,
            boot_id: "boot-1".into(),
            event_type: "accepted".into(),
            payload_json: "{}".into(),
        };
        assert_eq!(ev.cursor, 1);
    }
}
