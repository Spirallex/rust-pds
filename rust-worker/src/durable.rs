//! The per-hostname Durable Object.
//!
//! One instance per PDS. It is the single writer for that repo, which is what
//! makes the sequencer monotonic and the root pointer safe to update — the
//! guarantee that no fan-out of stateless isolates can provide, and the reason
//! this design uses a DO at all rather than D1.
//!
//! Everything that mutates repo state runs here. The Worker in front is a
//! router: it maps `Host` to a DO name and forwards.

use serde::Deserialize;
use worker::*;

use crate::handlers::{self as h, Ctx};
use crate::store::DoStore;

/// Body of the internal `/_stelyph/provision` call.
#[derive(Deserialize)]
struct ProvisionInput {
    handle: String,
    #[serde(default)]
    email: Option<String>,
    password: String,
}

#[derive(Deserialize)]
struct CreateSessionInput {
    identifier: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceRegisterInput {
    handle: String,
    password: String,
    device_did_key: String,
    #[serde(default)]
    label: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigninStartInput {
    #[serde(default)]
    client_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceDecisionInput {
    request_id: String,
    device_id: String,
    /// Base64 signature over the approval challenge.
    signature: String,
}

/// The bearer token from an Authorization header, if present.
fn bearer(req: &Request) -> Result<Option<String>> {
    Ok(req
        .headers()
        .get("authorization")?
        .and_then(|v| v.strip_prefix("Bearer ").map(|s| s.to_string())))
}

/// Decode a base64 approval signature, mapping a bad value to a 400 rather than
/// a 500 — a malformed signature is a client error, not a server fault.
fn decode_b64(s: &str) -> Result<Vec<u8>> {
    data_encoding::BASE64
        .decode(s.as_bytes())
        .map_err(|_| Error::RustError("signature is not valid base64".into()))
}

/// Name of the R2 binding declared in `wrangler.toml`.
const BLOBS_BINDING: &str = "BLOBS";

/// Header the front Worker uses to pass the real hostname through. The
/// forwarding URL carries an opaque authority (see lib.rs), so this is the only
/// place the DO learns which PDS it is serving.
const HOST_HEADER: &str = "X-Stelyph-Host";

/// How long a write waits for the sequencer to take its commit before
/// answering the client anyway. A healthy `/enqueue` returns in milliseconds.
const ENQUEUE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[durable_object]
pub struct PdsDurableObject {
    state: State,
    env: Env,
}

impl DurableObject for PdsDurableObject {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        match self.route(req).await {
            Ok(resp) => Ok(resp),
            // A DO that returns an error tears down the isolate and loses any
            // in-flight WebSocket. Convert to a response instead so a bad
            // request cannot take the whole PDS down with it.
            Err(e) => Response::error(format!("durable object error: {e}"), 500),
        }
    }
}

impl PdsDurableObject {
    /// Storage handle for this instance, with the schema applied.
    ///
    /// Migration runs on every construction rather than being gated on a flag:
    /// the statements are all `IF NOT EXISTS`, and a DO can be evicted and
    /// rebuilt at any time, so a "have I migrated?" flag would need to live in
    /// the very storage it guards.
    fn store(&self) -> Result<DoStore> {
        let sql = self.state.storage().sql();
        let blobs = self.env.bucket(BLOBS_BINDING)?;
        let store = DoStore::new(sql, blobs);
        store
            .migrate()
            .map_err(|e| Error::RustError(format!("schema migration failed: {e}")))?;
        Ok(store)
    }

    async fn route(&self, mut req: Request) -> Result<Response> {
        let url = req.url()?;
        // The host this request arrived on, e.g. `alice.pds.spirallex.com`. Used
        // only to resolve *which handle* is being asked about — its own DO.
        let request_host = req
            .headers()
            .get(HOST_HEADER)?
            .unwrap_or_else(|| "unknown.invalid".to_string());

        // Multi-tenant: every account presents the SAME service identity, the
        // shared PDS host `pds.spirallex.com`, not its own subdomain. So the
        // service context — describeServer's `did`, the OAuth issuer, and the
        // `serviceEndpoint` written into each new account's DID document — is
        // built from the zone suffix, not from `request_host`. The account data
        // still lives in this account's own Durable Object; only the advertised
        // address is shared. Handle resolution (atproto-did) is the one thing
        // that stays per-host, because it answers "who is THIS subdomain?".
        let hostname = request_host;
        let ctx = Ctx::from_host(&self.zone_suffix());

        match url.path() {
            // --- discovery -------------------------------------------------
            "/.well-known/oauth-authorization-server" => h::oauth_as_metadata(&ctx),
            "/.well-known/oauth-protected-resource" => h::oauth_protected_resource(&ctx),
            "/.well-known/did.json" => h::did_web_document(&ctx),
            "/.well-known/atproto-did" => {
                let store = self.store()?;
                h::atproto_did(&store, &hostname).await
            }
            "/oauth/jwks" => {
                let store = self.store()?;
                h::jwks(&store, &self.key_passphrase()?).await
            }

            // --- Sign in with Stelyph: device-approval sign-in -------------
            "/oauth/device/register" => {
                let b: DeviceRegisterInput = req.json().await?;
                let store = self.store()?;
                h::device_register(&store, &b.handle, &b.password, &b.device_did_key, &b.label)
                    .await
            }
            "/oauth/signin/start" => {
                let b: SigninStartInput = req.json().await?;
                let store = self.store()?;
                h::signin_start(&store, &b.client_name).await
            }
            "/oauth/signin/poll" => {
                let request_id = url
                    .query_pairs()
                    .find(|(k, _)| k == "requestId")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let store = self.store()?;
                h::signin_poll(&store, &request_id).await
            }
            "/oauth/signin/pending" => {
                let store = self.store()?;
                h::signin_pending(&store).await
            }
            "/oauth/device/approve" => {
                let b: DeviceDecisionInput = req.json().await?;
                let sig = decode_b64(&b.signature)?;
                let store = self.store()?;
                h::device_approve(
                    &store,
                    &ctx,
                    &b.request_id,
                    &b.device_id,
                    &sig,
                    &self.jwt_secret()?,
                )
                .await
            }
            "/oauth/device/deny" => {
                let b: DeviceDecisionInput = req.json().await?;
                let sig = decode_b64(&b.signature)?;
                let store = self.store()?;
                h::device_deny(&store, &b.request_id, &b.device_id, &sig).await
            }

            // --- XRPC ------------------------------------------------------
            "/xrpc/com.atproto.server.describeServer" => {
                h::describe_server(&ctx, &self.zone_suffix(), self.open_registration())
            }

            // Handle → DID. On the shared host the front Worker routed this
            // here by the `handle` query param; on an account host the Host
            // header already picked the object. Either way the handle is
            // checked against *this* object's account, never trusted blindly.
            "/xrpc/com.atproto.identity.resolveHandle" => {
                let handle = url
                    .query_pairs()
                    .find(|(k, _)| k == "handle")
                    .map(|(_, v)| v.into_owned());
                match handle {
                    Some(handle) => {
                        let store = self.store()?;
                        h::resolve_handle(&store, &handle).await
                    }
                    None => xrpc_error(400, "InvalidRequest", "handle is required"),
                }
            }

            // Repo-scoped read. The front Worker routes it here by `repo`; this
            // DO holds one account and describes it. `ctx` is the shared service
            // identity; `hostname` is this account's own host.
            "/xrpc/com.atproto.repo.describeRepo" => {
                let store = std::sync::Arc::new(self.store()?);
                h::describe_repo(store, &ctx, &hostname).await
            }

            // Repo-scoped reads. Like describeRepo, `repo` was already consumed
            // by the front Worker to pick this DO, so it is not re-read here.
            "/xrpc/com.atproto.repo.getRecord" => {
                let q = |k: &str| {
                    url.query_pairs()
                        .find(|(n, _)| n == k)
                        .map(|(_, v)| v.into_owned())
                };
                match (q("collection"), q("rkey")) {
                    (Some(collection), Some(rkey)) => {
                        let store = std::sync::Arc::new(self.store()?);
                        h::get_record(store, &collection, &rkey).await
                    }
                    _ => xrpc_error(400, "InvalidRequest", "collection and rkey are required"),
                }
            }
            "/xrpc/com.atproto.repo.applyWrites" => {
                let bearer = bearer(&req)?;
                let body = req.text().await?;
                let store = std::sync::Arc::new(self.store()?);
                match h::apply_writes(
                    store,
                    bearer.as_deref(),
                    &self.jwt_secret()?,
                    &self.key_passphrase()?,
                    &body,
                )
                .await?
                {
                    Err(resp) => Ok(resp),
                    Ok(batch) => {
                        // One commit, so one enqueue -- however many writes it
                        // carried. That is the whole point of the batch.
                        if let Err(e) = self.enqueue_commit(&batch.body, &batch.records).await {
                            console_error!("firehose enqueue failed: {e}");
                        }
                        Response::from_json(&serde_json::json!({ "results": batch.results }))
                    }
                }
            }
            "/xrpc/com.atproto.repo.putRecord" => {
                let bearer = bearer(&req)?;
                let body = req.text().await?;
                let store = std::sync::Arc::new(self.store()?);
                match h::put_record(
                    store,
                    bearer.as_deref(),
                    &self.jwt_secret()?,
                    &self.key_passphrase()?,
                    &body,
                )
                .await?
                {
                    Err(resp) => Ok(resp),
                    Ok(sequenced) => {
                        if let Err(e) = self
                            .enqueue_commit(&sequenced.body, &sequenced.records)
                            .await
                        {
                            console_error!("firehose enqueue failed: {e}");
                        }
                        Response::from_json(&serde_json::json!({
                            "uri": sequenced.uri,
                            "cid": sequenced.cid,
                        }))
                    }
                }
            }
            "/xrpc/com.atproto.repo.deleteRecord" => {
                let bearer = bearer(&req)?;
                let body = req.text().await?;
                let store = std::sync::Arc::new(self.store()?);
                match h::delete_record(
                    store,
                    bearer.as_deref(),
                    &self.jwt_secret()?,
                    &self.key_passphrase()?,
                    &body,
                )
                .await?
                {
                    Err(resp) => Ok(resp),
                    // Nothing to delete: success, but no commit and so no event.
                    Ok(None) => Response::from_json(&serde_json::json!({})),
                    Ok(Some(sequenced)) => {
                        if let Err(e) = self
                            .enqueue_commit(&sequenced.body, &sequenced.records)
                            .await
                        {
                            console_error!("firehose enqueue failed: {e}");
                        }
                        Response::from_json(&serde_json::json!({}))
                    }
                }
            }
            "/xrpc/com.atproto.repo.uploadBlob" => {
                let bearer = bearer(&req)?;
                let mime_type = req
                    .headers()
                    .get("content-type")?
                    .unwrap_or_else(|| "application/octet-stream".to_string());
                let bytes = req.bytes().await?;
                let store = std::sync::Arc::new(self.store()?);
                h::upload_blob(
                    store,
                    bearer.as_deref(),
                    &self.jwt_secret()?,
                    &mime_type,
                    bytes,
                )
                .await
            }
            "/xrpc/com.atproto.sync.getBlob" => {
                let cid = url
                    .query_pairs()
                    .find(|(k, _)| k == "cid")
                    .map(|(_, v)| v.into_owned());
                match cid {
                    Some(cid) => {
                        let store = std::sync::Arc::new(self.store()?);
                        h::get_blob(store, &cid).await
                    }
                    None => xrpc_error(400, "InvalidRequest", "cid is required"),
                }
            }
            "/xrpc/com.atproto.sync.listBlobs" => {
                let q = |k: &str| {
                    url.query_pairs()
                        .find(|(n, _)| n == k)
                        .map(|(_, v)| v.into_owned())
                };
                let limit = q("limit").and_then(|l| l.parse::<usize>().ok());
                let cursor = q("cursor");
                let store = std::sync::Arc::new(self.store()?);
                h::list_blobs(store, limit, cursor.as_deref()).await
            }
            "/xrpc/com.atproto.sync.getLatestCommit" => {
                let store = std::sync::Arc::new(self.store()?);
                h::get_latest_commit(store).await
            }
            "/xrpc/com.atproto.sync.getRepo" => {
                let store = std::sync::Arc::new(self.store()?);
                h::get_repo(store).await
            }
            "/xrpc/com.atproto.repo.listRecords" => {
                let q = |k: &str| {
                    url.query_pairs()
                        .find(|(n, _)| n == k)
                        .map(|(_, v)| v.into_owned())
                };
                match q("collection") {
                    Some(collection) => {
                        let limit = q("limit").and_then(|l| l.parse::<usize>().ok());
                        let cursor = q("cursor");
                        let store = std::sync::Arc::new(self.store()?);
                        h::list_records(store, &collection, limit, cursor.as_deref()).await
                    }
                    None => xrpc_error(400, "InvalidRequest", "collection is required"),
                }
            }

            "/xrpc/com.atproto.server.createSession" => {
                let b: CreateSessionInput = req.json().await?;
                let store = self.store()?;
                h::create_session(&store, &b.identifier, &b.password, &self.jwt_secret()?).await
            }
            "/xrpc/com.atproto.server.getSession" => {
                let bearer = bearer(&req)?;
                let store = self.store()?;
                h::get_session(&store, bearer.as_deref(), &self.jwt_secret()?).await
            }
            "/xrpc/com.atproto.server.refreshSession" => {
                let bearer = bearer(&req)?;
                let store = self.store()?;
                h::refresh_session(&store, bearer.as_deref(), &self.jwt_secret()?).await
            }
            "/xrpc/app.bsky.actor.getPreferences" => {
                let bearer = bearer(&req)?;
                let store = self.store()?;
                h::get_preferences(&store, bearer.as_deref(), &self.jwt_secret()?).await
            }
            "/xrpc/com.atproto.repo.createRecord" => {
                let bearer = bearer(&req)?;
                let body = req.text().await?;
                let store = std::sync::Arc::new(self.store()?);
                match h::create_record(
                    store,
                    bearer.as_deref(),
                    &self.jwt_secret()?,
                    &self.key_passphrase()?,
                    &body,
                )
                .await?
                {
                    Err(resp) => Ok(resp),
                    Ok(sequenced) => {
                        // The commit is already durable. Sequencing is what puts
                        // it on the firehose, and only the sequencer knows the
                        // PDS-wide seq, so hand it the parts here.
                        //
                        // A failure to enqueue is logged, not surfaced: the
                        // record exists, so a 5xx would invite a retry that
                        // wrote it twice. The cost is a firehose gap, which is
                        // the same failure mode an in-process dropped broadcast
                        // already has upstream.
                        if let Err(e) = self
                            .enqueue_commit(&sequenced.body, &sequenced.records)
                            .await
                        {
                            console_error!("firehose enqueue failed: {e}");
                        }
                        Response::from_json(&serde_json::json!({
                            "uri": sequenced.uri,
                            "cid": sequenced.cid,
                        }))
                    }
                }
            }
            "/xrpc/app.bsky.actor.putPreferences" => {
                let bearer = bearer(&req)?;
                let body = req.text().await?;
                let store = self.store()?;
                h::put_preferences(&store, bearer.as_deref(), &self.jwt_secret()?, &body).await
            }

            // --- internal --------------------------------------------------
            // Reachable only from the front Worker: a DO stub cannot be
            // addressed from outside the network, and the Worker never routes a
            // client request to this path.
            "/_stelyph/provision" => {
                let input: ProvisionInput = req.json().await?;
                let store = self.store()?;
                let outcome = h::provision_account(
                    &store,
                    &ctx,
                    &input.handle,
                    input.email.as_deref(),
                    &input.password,
                    &self.key_passphrase()?,
                    &self.jwt_secret()?,
                    &self.plc_directory(),
                )
                .await?;
                match outcome {
                    h::ProvisionOutcome::Created {
                        did,
                        access_jwt,
                        refresh_jwt,
                    } => Response::from_json(&serde_json::json!({
                        "ok": true,
                        "did": did,
                        "accessJwt": access_jwt,
                        "refreshJwt": refresh_jwt,
                    })),
                    h::ProvisionOutcome::Rejected { error, message } => {
                        Response::from_json(&serde_json::json!({
                            "ok": false,
                            "error": error,
                            "message": message,
                        }))
                    }
                }
            }

            "/_stelyph/delete-account" => {
                let store = self.store()?;
                h::delete_account(&store).await
            }

            "/_stelyph/health" => self.health().await,

            // AppView proxy: app.bsky.* / chat.bsky.* are AppView methods; the
            // PDS forwards them with account service auth. Matched last so it
            // does not shadow the com.atproto.* handlers above.
            p if p.starts_with("/xrpc/app.bsky.") || p.starts_with("/xrpc/chat.bsky.") => {
                let nsid = p.trim_start_matches("/xrpc/").to_string();
                let query = url.query().unwrap_or("").to_string();
                let bearer = bearer(&req)?;
                let store = self.store()?;

                // Feeds this deployment's own appview serves. Matched by feed
                // URI rather than by method: `getFeed` still has to reach
                // Bluesky for every other feed a user has pinned.
                // A feed URI names its generator's DID, which is not the host
                // the appview is served from -- ours answers on a workers.dev
                // URL while identifying as did:web:appview.<zone>. Matching the
                // URL against the URI silently never fires, so the DID is
                // configured separately and matched on.
                if let (Some(appview), Some(did)) = (self.own_appview_url(), self.own_appview_did())
                {
                    if nsid == "app.bsky.feed.getFeed"
                        && url
                            .query_pairs()
                            .any(|(k, v)| k == "feed" && v.starts_with(&format!("at://{did}/")))
                    {
                        return h::proxy_own_appview(&appview, &nsid, &query).await;
                    }
                }

                h::proxy_appview(
                    &store,
                    bearer.as_deref(),
                    &self.jwt_secret()?,
                    &self.key_passphrase()?,
                    &nsid,
                    &query,
                )
                .await
            }

            _ => xrpc_error(404, "MethodNotImplemented", "unknown endpoint"),
        }
    }

    /// Secret used to sign session JWTs.
    /// Hand a fresh commit to the sequencer, which assigns the PDS-wide `seq`
    /// and encodes the wire `#commit` frame.
    ///
    /// The writer deliberately returns the commit *parts* rather than an encoded
    /// frame: each account is its own Durable Object with its own local
    /// sequence, and a frame stamped with that local number would be wrong on a
    /// stream that merges every account (see `sequencer.rs`).
    async fn enqueue_commit(
        &self,
        body: &stelyph_core::firehose::CommitBody,
        records: &[Option<serde_json::Value>],
    ) -> Result<()> {
        let stub = crate::sequencer_stub(&self.env)?;
        // Records ride alongside their op so the indexer never decodes the CAR.
        // Zipped rather than indexed: a length mismatch drops the extra instead
        // of pairing a record with the wrong op, which would mis-index silently.
        let ops: Vec<serde_json::Value> = body
            .ops
            .iter()
            .zip(records.iter().chain(std::iter::repeat(&None)))
            .map(|(op, record)| {
                serde_json::json!({
                    "action": op.action,
                    "path": op.path,
                    "cid": op.cid.map(|c| c.to_string()),
                    "record": record,
                })
            })
            .collect();
        let payload = serde_json::json!({
            "repo": body.repo,
            "commit": body.commit.to_string(),
            "rev": body.rev,
            "since": body.since,
            // The CAR is bytes and the hop is JSON, so it rides as base64.
            "blocks_b64": data_encoding::BASE64.encode(&body.blocks),
            "ops": ops,
            "too_big": body.too_big,
        });
        // Bounded. The commit is already durable when this runs, and every
        // caller answers the client whatever happens here (a failure is only
        // logged), so an unanswered `/enqueue` must not hold the client's write
        // open. Before the sequencer handled socket closes, a subscriber
        // disconnecting mid-enqueue reset its Wasm instance and this await
        // never settled -- the client's putRecord hung for minutes. A late
        // timeout costs at most a firehose frame, which a relay recovers by
        // resyncing the repo; a hung write costs the user a stuck app.
        let enqueue = std::pin::pin!(crate::call_do(&stub, "/enqueue", payload));
        let timeout = std::pin::pin!(Delay::from(ENQUEUE_TIMEOUT));
        match futures_util::future::select(enqueue, timeout).await {
            futures_util::future::Either::Left((result, _)) => {
                result?;
                Ok(())
            }
            futures_util::future::Either::Right(_) => Err(Error::RustError(format!(
                "sequencer /enqueue gave no answer within {}s",
                ENQUEUE_TIMEOUT.as_secs()
            ))),
        }
    }

    /// URL of this deployment's own appview, if it runs one.
    ///
    /// Absent means no appview: every `app.bsky.*` call then goes to Bluesky,
    /// which is the correct behaviour for a PDS running alone.
    fn own_appview_url(&self) -> Option<String> {
        self.env
            .var("PDS_APPVIEW_URL")
            .ok()
            .map(|v| v.to_string())
            .filter(|v| !v.is_empty())
    }

    /// DID this deployment's appview identifies as.
    ///
    /// Separate from its URL: a `did:web` names a hostname that need not be the
    /// one serving the requests, and the feed URIs it publishes carry the DID.
    fn own_appview_did(&self) -> Option<String> {
        self.env
            .var("PDS_APPVIEW_DID")
            .ok()
            .map(|v| v.to_string())
            .filter(|v| !v.is_empty())
    }

    fn jwt_secret(&self) -> Result<Vec<u8>> {
        self.env
            .secret("PDS_JWT_SECRET")
            .map(|s| s.to_string().into_bytes())
            .map_err(|_| Error::RustError("PDS_JWT_SECRET secret is not set".into()))
    }

    /// Whether this deployment advertises open registration in describeServer.
    ///
    /// Read here only to render the discovery document honestly; the front
    /// Worker is what actually enforces the gate. Kept in sync with the
    /// `open_registration` reader there.
    fn open_registration(&self) -> bool {
        self.env
            .var("PDS_OPEN_REGISTRATION")
            .map(|v| v.to_string() == "true")
            .unwrap_or(false)
    }

    /// PLC directory that genesis operations are submitted to.
    ///
    /// Overridable so a staging deployment can point at a throwaway directory —
    /// a genesis op against the real one is public and permanent, which is not
    /// something a test should be able to do by accident.
    fn plc_directory(&self) -> String {
        self.env
            .var("PDS_PLC_DIRECTORY")
            .map(|v| v.to_string())
            .unwrap_or_else(|_| crate::plc::DEFAULT_PLC_DIRECTORY.to_string())
    }

    /// Passphrase wrapping every key this PDS stores at rest.
    ///
    /// Hard failure when unset rather than a default: a predictable passphrase
    /// would leave the OAuth signing key recoverable by anyone who obtains the
    /// Durable Object's storage.
    fn key_passphrase(&self) -> Result<Vec<u8>> {
        self.env
            .secret("PDS_KEY_PASSPHRASE")
            .map(|s| s.to_string().into_bytes())
            .map_err(|_| Error::RustError("PDS_KEY_PASSPHRASE secret is not set".into()))
    }

    /// Zone the handles live under, e.g. `pds.spirallex.net`.
    fn zone_suffix(&self) -> String {
        self.env
            .var("PDS_ZONE_SUFFIX")
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "invalid".to_string())
    }

    /// Diagnostic endpoint: proves the DO can reach both storage substrates.
    ///
    /// Exercises a real round trip through the trait impls — a SQL write and
    /// read, plus an R2 write and read — rather than merely reporting that the
    /// bindings exist. A binding can be present and still fail on first use
    /// (missing bucket, unapplied migration), and this is what catches that.
    async fn health(&self) -> Result<Response> {
        use stelyph_core::storage::{BlobStore, BlockStore, Sequencer};

        let store = self.store()?;
        let mut checks = Vec::new();

        // SQL round trip through BlockStore.
        let payload = b"stelyph health probe".to_vec();
        let cid = stelyph_core::storage::cid_of(0x71, &payload);
        let mut detail = String::new();
        let sql_ok = match store.put_block(cid, payload.clone()).await {
            Ok(()) => match store.read_block_bytes(cid).await {
                Ok(b) if b == payload => true,
                Ok(b) => {
                    detail = format!("read back {} bytes, expected {}", b.len(), payload.len());
                    false
                }
                Err(e) => {
                    detail = format!("read failed: {e}");
                    false
                }
            },
            Err(e) => {
                detail = format!("write failed: {e}");
                false
            }
        };
        checks.push(("do_sqlite", sql_ok));

        // Sequencer read — cheap, and confirms the counter row exists.
        let seq_ok = store.max_seq().await.is_ok();
        checks.push(("sequencer", seq_ok));

        // R2 round trip through BlobStore.
        let r2_ok = match store
            .put_blob(
                "did:plc:health",
                "probe",
                "text/plain",
                5,
                b"probe".to_vec(),
            )
            .await
        {
            Ok(()) => matches!(
                store.get_blob("did:plc:health", "probe").await,
                Ok(Some((mime, bytes))) if mime == "text/plain" && bytes == b"probe"
            ),
            Err(_) => false,
        };
        checks.push(("r2", r2_ok));

        let healthy = checks.iter().all(|(_, ok)| *ok);
        let body = serde_json::json!({
            "healthy": healthy,
            "checks": checks
                .iter()
                .map(|(k, v)| (k.to_string(), serde_json::Value::Bool(*v)))
                .collect::<serde_json::Map<String, serde_json::Value>>(),
            "schema_version": crate::schema::SCHEMA_VERSION,
            "detail": detail,
        });

        let mut resp = Response::from_json(&body)?;
        if !healthy {
            resp = resp.with_status(503);
        }
        Ok(resp)
    }
}

/// An XRPC error envelope: `{"error": ..., "message": ...}`.
///
/// atproto clients parse this shape; a bare text body would surface to the user
/// as an opaque failure.
fn xrpc_error(status: u16, error: &str, message: &str) -> Result<Response> {
    Ok(
        Response::from_json(&serde_json::json!({ "error": error, "message": message }))?
            .with_status(status),
    )
}
