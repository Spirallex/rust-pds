//! The firehose sequencer: one central Durable Object for the whole PDS.
//!
//! # Why this exists
//!
//! atproto exposes a single `com.atproto.sync.subscribeRepos` stream per PDS,
//! with a strictly monotonic `seq` across every account. But in this deployment
//! each account is its own Durable Object with its own local sequence, so those
//! per-account sequences must be *merged* into one PDS-wide stream. A relay
//! connects once, to the shared host, and expects one ordered log.
//!
//! This DO is that merge point. Exactly like the account DOs give a repo a
//! single writer, this single instance gives the whole PDS a single sequencer:
//! it owns the one global counter, assigns every event its PDS-wide `seq`,
//! persists it for backfill, and fans it out to live subscribers.
//!
//! # Flow
//!
//! - An account DO, on committing a repo change, POSTs the commit's fields to
//!   `/enqueue`. The sequencer allocates the next global `seq`, encodes the
//!   `#commit` frame with that seq, appends it to the log, and pushes it to
//!   every connected WebSocket.
//! - A relay opens `GET /xrpc/com.atproto.sync.subscribeRepos` (a WebSocket). If
//!   it passes `?cursor=N`, the sequencer first replays every logged frame with
//!   `seq > N`, then leaves the socket connected for live events.
//!
//! # Atomicity
//!
//! Allocating `seq` and appending the log are one synchronous, await-free step
//! on the DO's single thread, so two concurrent enqueues cannot be assigned the
//! same `seq` or logged out of order — the same guarantee the account DOs rely
//! on for their own sequence.

use serde::Deserialize;
use worker::*;

use stelyph_core::firehose::{encode_message_frame, CommitBody, RepoOp};

/// Fixed name of the single sequencer instance.
pub const SEQUENCER_DO_NAME: &str = "__sequencer__";

/// Queue binding the internal indexer consumes. Optional — see
/// `publish_to_indexer`.
const FIREHOSE_QUEUE_BINDING: &str = "FIREHOSE";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS seq_counter (id INTEGER PRIMARY KEY, next INTEGER NOT NULL);
INSERT OR IGNORE INTO seq_counter (id, next) VALUES (0, 1);
CREATE TABLE IF NOT EXISTS firehose_log (
    seq        INTEGER PRIMARY KEY,
    repo       TEXT NOT NULL,
    frame      BLOB NOT NULL,
    created_at TEXT NOT NULL
);
";

/// Fields of a repo commit, as an account DO hands them over — everything the
/// `#commit` body needs except `seq`, which is the sequencer's to assign.
#[derive(Deserialize)]
struct EnqueueReq {
    repo: String,
    /// The signed commit CID, as a string.
    commit: String,
    rev: String,
    #[serde(default)]
    since: Option<String>,
    /// CAR blocks for this commit, base64.
    #[serde(default)]
    blocks_b64: String,
    #[serde(default)]
    ops: Vec<EnqueueOp>,
    #[serde(default)]
    too_big: bool,
}

#[derive(Deserialize)]
struct EnqueueOp {
    action: String,
    path: String,
    #[serde(default)]
    cid: Option<String>,
    /// The record as JSON, absent on delete.
    ///
    /// Carried here so a consumer never has to decode the CAR to learn what was
    /// written. The blocks are still in the frame for the wire protocol, but an
    /// internal indexer wants the record, not the block that encodes it.
    #[serde(default)]
    record: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct CountRow {
    n: i64,
}

#[derive(Deserialize)]
struct FrameRow {
    #[serde(with = "serde_bytes")]
    frame: Vec<u8>,
}

#[durable_object]
pub struct SequencerDurableObject {
    state: State,
    env: Env,
}

impl DurableObject for SequencerDurableObject {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        match self.route(req).await {
            Ok(resp) => Ok(resp),
            Err(e) => Response::error(format!("sequencer error: {e}"), 500),
        }
    }

    // The three hibernation callbacks below MUST exist. The `worker` crate's
    // defaults are `unimplemented!()`, so without them every firehose
    // subscriber that disconnects panics this DO's Wasm instance. The runtime
    // then reinitialises it and any request in flight -- an `/enqueue` from an
    // account DO, hence a client's putRecord -- never gets a response and hangs
    // until the client gives up. That is how a sign-up stuck on "Setting up..."
    // was traced here (2026-12-29: 175 such panics in 3 days).

    /// A subscriber closed its socket. Complete the close handshake; the runtime
    /// then drops it from `get_websockets`. Codes 1005/1006 are reserved and may
    /// not be sent, so answer those with a normal closure.
    async fn websocket_close(
        &self,
        ws: WebSocket,
        code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        let code = reciprocal_close_code(code);
        // No reason echoed: the peer's may exceed the 123-byte limit, which
        // would make the close throw. The peer may also already be gone; a
        // failed reciprocal close loses nothing.
        let _ = ws.close(Some(code), None::<&str>);
        Ok(())
    }

    /// A socket errored. Close it; the subscriber reconnects with its cursor
    /// and backfills from `firehose_log`, so nothing is lost.
    async fn websocket_error(&self, ws: WebSocket, error: Error) -> Result<()> {
        console_warn!("firehose subscriber socket error: {error}");
        let _ = ws.close(Some(1011), Some("socket error"));
        Ok(())
    }

    /// `subscribeRepos` is server-to-client only; a subscriber has nothing to
    /// say. Ignore anything it sends rather than panic.
    async fn websocket_message(
        &self,
        _ws: WebSocket,
        _message: WebSocketIncomingMessage,
    ) -> Result<()> {
        Ok(())
    }
}

impl SequencerDurableObject {
    fn sql(&self) -> Result<SqlStorage> {
        let sql = self.state.storage().sql();
        for stmt in SCHEMA.split(';') {
            let stmt = stmt.trim();
            if !stmt.is_empty() {
                sql.exec(stmt, None)?;
            }
        }
        Ok(sql)
    }

    async fn route(&self, mut req: Request) -> Result<Response> {
        let url = req.url()?;
        let path = url.path().to_string();

        // The firehose subscription is a WebSocket upgrade.
        if path == "/xrpc/com.atproto.sync.subscribeRepos" {
            let cursor = url
                .query_pairs()
                .find(|(k, _)| k == "cursor")
                .and_then(|(_, v)| v.parse::<i64>().ok());
            return self.subscribe(cursor);
        }

        match path.as_str() {
            "/enqueue" => {
                let body: EnqueueReq = req.json().await?;
                self.enqueue(body).await
            }
            // Test-only: inject a synthetic commit to exercise the sequencer end
            // to end while the write path that would feed it for real is not yet
            // on the Worker. Reachable only via the front Worker's admin path.
            "/_test-inject" => {
                let body: EnqueueReq = req.json().await?;
                self.enqueue(body).await
            }
            _ => Response::error("unknown sequencer endpoint", 404),
        }
    }

    /// Allocate the next global seq, encode + log the frame, broadcast it.
    ///
    /// **Await-free.** The seq read, its bump, and the log append are one
    /// indivisible step; nothing suspends between them, so the global order is
    /// total and gap-free.
    async fn enqueue(&self, ev: EnqueueReq) -> Result<Response> {
        let sql = self.sql()?;

        // Allocate seq.
        let rows: Vec<CountRow> = sql
            .exec("SELECT next AS n FROM seq_counter WHERE id = 0", vec![])?
            .to_array()?;
        let seq = rows.first().map(|r| r.n).unwrap_or(1);
        sql.exec(
            "UPDATE seq_counter SET next = ? WHERE id = 0",
            vec![SqlStorageValue::from(seq + 1)],
        )?;

        // Build the #commit body with the assigned seq and encode the frame.
        let commit_cid = cid::Cid::try_from(ev.commit.as_str())
            .map_err(|e| Error::RustError(format!("bad commit cid: {e}")))?;
        let blocks = data_encoding::BASE64
            .decode(ev.blocks_b64.as_bytes())
            .unwrap_or_default();
        let ops = ev
            .ops
            .iter()
            .map(|o| {
                Ok(RepoOp {
                    action: o.action.clone(),
                    path: o.path.clone(),
                    cid: match &o.cid {
                        Some(c) => Some(
                            cid::Cid::try_from(c.as_str())
                                .map_err(|e| Error::RustError(format!("bad op cid: {e}")))?,
                        ),
                        None => None,
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let body = CommitBody {
            seq,
            rebase: false,
            too_big: ev.too_big,
            repo: ev.repo.clone(),
            commit: commit_cid,
            rev: ev.rev.clone(),
            since: ev.since.clone(),
            blocks,
            ops,
            blobs: vec![],
            time: now_iso(),
            prev_data: None,
        };
        let frame = encode_message_frame("#commit", &body);

        // Persist for backfill.
        sql.exec(
            "INSERT INTO firehose_log (seq, repo, frame, created_at) VALUES (?, ?, ?, ?)",
            vec![
                SqlStorageValue::from(seq),
                SqlStorageValue::from(ev.repo.clone()),
                SqlStorageValue::from(frame.clone()),
                SqlStorageValue::from(now_iso()),
            ],
        )?;

        // Fan out to live subscribers. A send failure means a dead socket; the
        // subscriber will reconnect with its cursor and backfill, so dropping it
        // here loses nothing.
        for ws in self.state.get_websockets() {
            let _ = ws.send_with_bytes(&frame);
        }

        // Hand the commit to the internal indexer.
        //
        // A queue rather than a second websocket: the appview is request-shaped
        // like everything else here, and the sequencer's `seq` is already the
        // replay cursor, so nothing needs a long-lived connection between our
        // own components.
        //
        // Published after the frame is logged and fanned out, and a failure is
        // logged rather than returned: the commit is durable and already on the
        // wire by this point, so failing the caller would suggest the write did
        // not happen. The cost is an index that lags, which is recoverable by
        // replaying from `seq`; the cost of the alternative is a client retrying
        // a write that already succeeded.
        if let Err(e) = self.publish_to_indexer(seq, &ev).await {
            console_error!("indexer publish failed at seq {seq}: {e}");
        }

        Response::from_json(&serde_json::json!({ "ok": true, "seq": seq }))
    }

    /// Send one commit to the `firehose-events` queue.
    ///
    /// Absent binding is not an error: a deployment that runs no appview simply
    /// has no queue, and the PDS must not start failing writes because of it.
    async fn publish_to_indexer(&self, seq: i64, ev: &EnqueueReq) -> Result<()> {
        let Ok(queue) = self.env.queue(FIREHOSE_QUEUE_BINDING) else {
            return Ok(());
        };
        let msg = serde_json::json!({
            "seq": seq,
            "repo": ev.repo,
            "rev": ev.rev,
            "ops": ev.ops.iter().map(|o| serde_json::json!({
                "action": o.action,
                "path": o.path,
                "cid": o.cid,
                "record": o.record,
            })).collect::<Vec<_>>(),
        });
        // Sent as a JSON string, deliberately.
        //
        // `Queue::send` serialises through serde_wasm_bindgen, which turns a
        // serde_json::Value::Object into a JS `Map` rather than a plain object.
        // The consumer then sees no fields at all -- `event.ops is not
        // iterable`, with every message dead-lettered and nothing indexed.
        // Encoding to a string here makes the wire format explicit and
        // independent of how any binding chooses to map Rust types into JS.
        let payload = serde_json::to_string(&msg)
            .map_err(|e| Error::RustError(format!("encode indexer message: {e}")))?;
        queue.send(payload).await
    }

    /// Accept a firehose WebSocket. Backfill from `cursor`, then stay connected
    /// for live events (delivered by `enqueue` via `get_websockets`).
    fn subscribe(&self, cursor: Option<i64>) -> Result<Response> {
        let pair = WebSocketPair::new()?;
        let server = pair.server;

        // Hibernatable: the runtime holds the socket and hands it back via
        // `get_websockets`, so the DO need not stay resident between events.
        self.state.accept_web_socket(&server);

        // Replay the backlog the new subscriber missed. A cursor beyond the head
        // simply yields nothing, which is the correct "you're caught up".
        if let Some(after) = cursor {
            let sql = self.sql()?;
            let rows: Vec<FrameRow> = sql
                .exec(
                    "SELECT frame FROM firehose_log WHERE seq > ? ORDER BY seq ASC",
                    vec![SqlStorageValue::from(after)],
                )?
                .to_array()?;
            for row in rows {
                let _ = server.send_with_bytes(&row.frame);
            }
        }

        Response::from_websocket(pair.client)
    }
}

/// The close code to answer a subscriber's close with: its own, unless that is
/// one a peer may not send (1005/1006/1015 are reserved for reporting, others
/// are out of range), in which case a normal closure.
fn reciprocal_close_code(code: usize) -> u16 {
    u16::try_from(code)
        .ok()
        .filter(|c| matches!(c, 1000..=1003 | 1007..=1014 | 3000..=4999))
        .unwrap_or(1000)
}

fn now_iso() -> String {
    let ms = worker::Date::now().as_millis();
    js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms as f64))
        .to_iso_string()
        .as_string()
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::reciprocal_close_code;

    #[test]
    fn close_code_echoes_sendable_codes() {
        for c in [1000, 1001, 1002, 1003, 1007, 1011, 1014, 3000, 4999] {
            assert_eq!(reciprocal_close_code(c), c as u16);
        }
    }

    #[test]
    fn close_code_replaces_reserved_and_out_of_range() {
        for c in [0, 999, 1004, 1005, 1006, 1015, 2000, 2999, 5000, 70_000] {
            assert_eq!(reciprocal_close_code(c), 1000);
        }
    }
}
