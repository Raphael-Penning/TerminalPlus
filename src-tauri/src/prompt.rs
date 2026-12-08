//! Asking the user something (host key, password, passphrase, OTP) from the
//! backend. The Tauri implementation emits `prompt:request` and waits for the
//! frontend to call the `prompt_reply` command.

use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;

/// How long the backend waits for the frontend to answer before giving up
/// (e.g. the window was reloaded or the owning session was closed).
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Request fields that identify the owner of a prompt (session, SFTP, forward).
const TAG_KEYS: [&str; 3] = ["sessionId", "sftpId", "forwardId"];

#[async_trait::async_trait]
pub trait Prompter: Send + Sync {
    /// Returns `None` when the user cancelled.
    async fn ask(&self, request: Value) -> Option<Value>;
}

pub type SharedPrompter = Arc<dyn Prompter>;

struct Pending {
    tx: oneshot::Sender<Option<Value>>,
    /// `(key, value)` pairs copied from the request's owner tags (see `TAG_KEYS`).
    tags: Vec<(String, String)>,
}

#[derive(Default, Clone)]
pub struct PendingPrompts(Arc<Mutex<HashMap<String, Pending>>>);

impl PendingPrompts {
    /// Registers a waiting prompt. The owner tags of `request` are remembered
    /// so the prompt can later be cancelled with `cancel_matching`.
    pub fn insert(&self, id: String, tx: oneshot::Sender<Option<Value>>, request: &Value) {
        let tags = TAG_KEYS
            .iter()
            .filter_map(|k| request.get(*k).and_then(Value::as_str).map(|v| (k.to_string(), v.to_string())))
            .collect();
        self.0.lock().unwrap().insert(id, Pending { tx, tags });
    }
    pub fn resolve(&self, id: &str, value: Option<Value>) {
        let entry = self.0.lock().unwrap().remove(id);
        if let Some(p) = entry {
            let _ = p.tx.send(value);
        }
    }
    /// Drops a prompt without answering it (used when it timed out).
    fn forget(&self, id: &str) {
        self.0.lock().unwrap().remove(id);
    }
    pub fn cancel_all(&self) {
        for (_, p) in self.0.lock().unwrap().drain() {
            let _ = p.tx.send(None);
        }
    }
    /// Resolves with `None` every pending prompt whose request carried
    /// `key == value` among its owner tags (e.g. `"sessionId"`, `"s-1"`).
    pub fn cancel_matching(&self, key: &str, value: &str) {
        let mut map = self.0.lock().unwrap();
        let ids: Vec<String> = map
            .iter()
            .filter(|(_, p)| p.tags.iter().any(|(k, v)| k == key && v == value))
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            if let Some(p) = map.remove(&id) {
                let _ = p.tx.send(None);
            }
        }
    }
}

/// Waits for the reply to a registered prompt; on timeout the entry is removed
/// and the prompt counts as cancelled.
async fn await_reply(pending: &PendingPrompts, id: &str, rx: oneshot::Receiver<Option<Value>>, limit: Duration) -> Option<Value> {
    match tokio::time::timeout(limit, rx).await {
        Ok(reply) => reply.ok().flatten(),
        Err(_) => {
            pending.forget(id);
            None
        }
    }
}

pub struct TauriPrompter {
    pub app: tauri::AppHandle,
    pub pending: PendingPrompts,
}

#[async_trait::async_trait]
impl Prompter for TauriPrompter {
    async fn ask(&self, mut request: Value) -> Option<Value> {
        use tauri::Emitter;
        let id = crate::store::new_id();
        let (tx, rx) = oneshot::channel();
        self.pending.insert(id.clone(), tx, &request);
        request["reqId"] = Value::String(id.clone());
        if self.app.emit("prompt:request", request).is_err() {
            self.pending.resolve(&id, None);
        }
        await_reply(&self.pending, &id, rx, PROMPT_TIMEOUT).await
    }
}

/// Wraps another prompter and adds fields (e.g. `sessionId`) to every request.
pub struct TaggedPrompter {
    pub inner: SharedPrompter,
    pub tags: Value,
}

#[async_trait::async_trait]
impl Prompter for TaggedPrompter {
    async fn ask(&self, mut request: Value) -> Option<Value> {
        if let (Value::Object(r), Value::Object(t)) = (&mut request, &self.tags) {
            for (k, v) in t {
                r.insert(k.clone(), v.clone());
            }
        }
        self.inner.ask(request).await
    }
}

/// Answers prompts from a fixed script (tests).
pub struct ScriptedPrompter(pub Mutex<Vec<Option<Value>>>);

#[async_trait::async_trait]
impl Prompter for ScriptedPrompter {
    async fn ask(&self, _request: Value) -> Option<Value> {
        let mut q = self.0.lock().unwrap();
        if q.is_empty() {
            None
        } else {
            q.remove(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn resolve_delivers_value() {
        let pending = PendingPrompts::default();
        let (tx, rx) = oneshot::channel();
        pending.insert("r1".into(), tx, &json!({ "kind": "password" }));
        pending.resolve("r1", Some(json!({ "value": "x" })));
        let got = await_reply(&pending, "r1", rx, Duration::from_secs(5)).await;
        assert_eq!(got, Some(json!({ "value": "x" })));
        assert!(pending.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn timeout_returns_none_and_removes_entry() {
        let pending = PendingPrompts::default();
        let (tx, rx) = oneshot::channel();
        pending.insert("r2".into(), tx, &json!({ "kind": "password" }));
        let got = await_reply(&pending, "r2", rx, Duration::from_millis(10)).await;
        assert_eq!(got, None);
        assert!(pending.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cancel_matching_only_hits_owner_tag() {
        let pending = PendingPrompts::default();
        let (tx_a, mut rx_a) = oneshot::channel();
        let (tx_b, mut rx_b) = oneshot::channel();
        pending.insert("a".into(), tx_a, &json!({ "kind": "text", "sessionId": "s-1" }));
        pending.insert("b".into(), tx_b, &json!({ "kind": "text", "sessionId": "s-2" }));
        pending.cancel_matching("sessionId", "s-1");
        assert_eq!(rx_a.try_recv(), Ok(None));
        assert!(matches!(rx_b.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        // Different key with the same value must not match.
        pending.cancel_matching("sftpId", "s-2");
        assert!(matches!(rx_b.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        pending.cancel_matching("sessionId", "s-2");
        assert_eq!(rx_b.try_recv(), Ok(None));
    }
}
