//! AT Protocol PDS on Cloudflare Workers.
//!
//! The Worker is a router. Each request's `Host` names a PDS; that name selects
//! a Durable Object, which owns all state for that PDS and does the work. The
//! indirection is what gives every repo a single writer, and with it a monotonic
//! sequencer and a safely-updated root pointer.
//!
//! Registration is the exception, and has to be. Because a Durable Object is
//! named after a hostname, a hostname nobody has claimed yet resolves to an
//! empty object — so an account-creation gate living inside that object would
//! see a blank slate every time and let anyone claim anything. The gate
//! therefore runs *here*, in front, against a single registry object that sees
//! every hostname at once. See `registry.rs`.

mod durable;
mod handlers;
mod plc;
mod register;
mod registry;
mod schema;
mod sequencer;
mod store;

use worker::*;

/// Per-PDS Durable Object binding, as declared in `wrangler.toml`.
const PDS_BINDING: &str = "PDS";
/// Registry Durable Object binding.
const REGISTRY_BINDING: &str = "REGISTRY";
/// Firehose sequencer Durable Object binding.
const SEQUENCER_BINDING: &str = "SEQUENCER";

#[event(start)]
fn start() {
    // Surface Rust panics as readable stack traces in `wrangler tail` instead of
    // an opaque "unreachable executed".
    console_error_panic_hook::set_once();
}

#[event(fetch)]
async fn fetch(req: HttpRequest, env: Env, ctx: Context) -> Result<HttpResponse> {
    // CORS preflight: browser clients (bsky.app web) send an OPTIONS before any
    // cross-origin XRPC call. Answer it here, before routing, or every call 404s
    // at the preflight and never reaches the real endpoint.
    if req.method() == http::Method::OPTIONS {
        // Echo whatever headers the preflight asks about. A fixed list breaks
        // the moment a client sends one that is not on it, and the browser then
        // refuses the request before it is ever sent -- which surfaces as an
        // opaque "Failed to fetch" rather than anything a server log would show.
        let requested = req
            .headers()
            .get("access-control-request-headers")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut r = http::Response::new(worker::Body::empty());
        *r.status_mut() = http::StatusCode::NO_CONTENT;
        add_cors(r.headers_mut(), requested.as_deref());
        return Ok(r);
    }
    let mut resp = dispatch(req, env, ctx).await?;
    // Stamp CORS on every real response so the browser accepts it.
    add_cors(resp.headers_mut(), None);
    Ok(resp)
}

/// Permissive CORS — atproto PDS endpoints are public reads and token-gated
/// writes, so `*` is the standard posture (bsky.social answers the same).
///
/// `requested` is the preflight's `Access-Control-Request-Headers`, echoed back
/// when present. Reflecting is safe here precisely because the origin is `*`
/// and credentials are never allowed: the browser sends no cookies, so allowing
/// a header grants a caller nothing it could not already send with curl. What
/// it buys is not breaking every time the client adds a header -- `x-bsky-topics`
/// is what broke feeds, and a fixed list would have broken again on the next one.
fn add_cors(h: &mut http::HeaderMap, requested: Option<&str>) {
    use http::header::{HeaderName, HeaderValue};

    /// Sent when a preflight names no headers, so a client that asks for
    /// nothing still gets the ones every atproto call needs.
    const BASE_HEADERS: &str = "content-type,authorization,atproto-accept-labelers,atproto-proxy";

    h.insert("access-control-allow-origin", HeaderValue::from_static("*"));
    h.insert(
        "access-control-allow-methods",
        HeaderValue::from_static("GET,POST,OPTIONS"),
    );
    let allow = match requested {
        // A header name is a restricted token, but the value arrives from the
        // network, so it is validated rather than trusted: an unparsable one
        // falls back instead of poisoning the response.
        Some(v) => HeaderValue::from_str(v).unwrap_or(HeaderValue::from_static(BASE_HEADERS)),
        None => HeaderValue::from_static(BASE_HEADERS),
    };
    h.insert(
        HeaderName::from_static("access-control-allow-headers"),
        allow,
    );
    h.insert("access-control-max-age", HeaderValue::from_static("86400"));
}

async fn dispatch(req: HttpRequest, env: Env, _ctx: Context) -> Result<HttpResponse> {
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        // Strip any port so `example.pds.spirallex.net:8787` in local dev names
        // the same Durable Object as it would in production.
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();

    if host.is_empty() {
        return Response::error("missing Host header", 400)?.try_into();
    }

    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();
    let method = req.method().clone();
    let zone_suffix = zone_suffix(&env);

    // --- registration surface ---------------------------------------------
    // Served only from the signup host. On an account host these paths fall
    // through to the DO, which 404s them — `alice.pds.example.net/` is Alice's
    // PDS, not a second front door onto the registry.
    if is_signup_host(&host, &zone_suffix, signup_host(&env).as_deref()) {
        let route = path.split('?').next().unwrap_or("/");
        match (&method, route) {
            (&http::Method::GET, "/") => {
                let mut resp = Response::ok(register::registration_page(
                    &zone_suffix,
                    open_registration(&env),
                ))?;
                resp.headers_mut()
                    .set("content-type", "text/html; charset=utf-8")?;
                return resp.try_into();
            }
            (&http::Method::POST, "/register/check") => {
                let body = read_body(req).await?;
                return check_handle(&env, &body).await?.try_into();
            }
            (&http::Method::POST, "/xrpc/com.atproto.server.createAccount") => {
                let body = read_body(req).await?;
                return create_account(&env, &zone_suffix, &body).await?.try_into();
            }
            (&http::Method::POST, "/_stelyph/admin/invite") => {
                let token = req
                    .headers()
                    .get("x-stelyph-admin")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                let body = read_body(req).await?;
                return mint_invite(&env, &token, &body).await?.try_into();
            }
            (&http::Method::POST, "/_stelyph/admin/delete-account") => {
                let token = req
                    .headers()
                    .get("x-stelyph-admin")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                let body = read_body(req).await?;
                return delete_account(&env, &zone_suffix, &token, &body)
                    .await?
                    .try_into();
            }
            (&http::Method::POST, "/_stelyph/admin/firehose-inject") => {
                let token = req
                    .headers()
                    .get("x-stelyph-admin")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                let body = read_body(req).await?;
                return firehose_inject(&env, &token, &body).await?.try_into();
            }
            _ => {}
        }
    }

    // `/_stelyph/*` on an account object is internal: provisioning, wiping,
    // health. The Worker reaches those paths by building its own request to the
    // stub (`call_pds_do`), never through the forwarder below -- which passes
    // the client's path through unchanged, so without this an unauthenticated
    // `POST alice.<zone>/_stelyph/delete-account` reached alice's object and
    // wiped it. The admin routes above are matched first and are unaffected.
    if path.starts_with("/_stelyph/") {
        return json_error(404, "NotFound", "Not found.")?.try_into();
    }

    // --- firehose: one PDS-wide subscribeRepos, served by the sequencer ----
    // Every account's events merge into a single ordered stream. A relay
    // connects here (a WebSocket upgrade), and the request goes to the one
    // sequencer DO regardless of which host it arrived on.
    if path
        .split('?')
        .next()
        .unwrap_or("")
        .ends_with("/xrpc/com.atproto.sync.subscribeRepos")
    {
        let stub = sequencer_stub(&env)?;
        let url = format!("https://stelyph.internal{path}");
        let mut init = RequestInit::new();
        // Preserve the upgrade: forward the original request so the WebSocket
        // handshake reaches the DO intact.
        let headers = Headers::new();
        if let Some(up) = req
            .headers()
            .get(http::header::UPGRADE)
            .and_then(|v| v.to_str().ok())
        {
            headers.set("upgrade", up)?;
        }
        init.with_headers(headers);
        let forwarded = Request::new_with_init(&url, &init)?;
        return stub.fetch_with_request(forwarded).await?.try_into();
    }

    // --- repo-scoped data requests on the shared host ----------------------
    // On the shared PDS host, a read like `getRecord?repo=alice.pds…` names its
    // target account in a query param, not in the Host. Resolve that to the
    // account's own hostname so the request reaches the right Durable Object;
    // without this every such request would land on the DO named after the
    // shared host, which holds no account. On an account host (`alice.pds…`) the
    // Host already selects the DO, so this only applies at the shared host.
    let target_host = if host == zone_suffix {
        match repo_scoped_target(&env, &path, &zone_suffix).await {
            Some(h) => h,
            // `resolveHandle` names its target the same way, in a `handle`
            // param, and needs the same fan-out for the same reason.
            None => resolve_handle_target(&path, &zone_suffix).unwrap_or_else(|| host.clone()),
        }
    } else {
        host.clone()
    };

    // createSession on the shared host names its account in the body
    // (`identifier`), not the Host. Read the body once, resolve the target, and
    // reuse the same body when forwarding.
    //
    // `req` (and its body stream) can be consumed only once, so for any mutating
    // method read the body here, up front, and reuse it below. The earlier
    // WebSocket/GET paths returned already, so `req` is needed for nothing but
    // its body from here on.
    let mut target_host = target_host;
    // Capture the bearer token before the body stream is consumed — auth'd
    // endpoints on the shared host route by the token's account.
    let bearer = req
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    // Captured for the same reason as the token, and before the body stream is
    // consumed: uploadBlob records this as the blob's mimeType, and a blob whose
    // type is lost renders as a download prompt instead of an image.
    let content_type = req
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    // Kept as bytes, not text: uploadBlob posts binary, and decoding it as UTF-8
    // would fail before the request ever reached a handler. The blob ceiling
    // applies only to that route, so an ordinary JSON body still cannot be used
    // to push megabytes through the Worker.
    let body_cap = if path.split('?').next().unwrap_or("") == "/xrpc/com.atproto.repo.uploadBlob" {
        stelyph_core::blob::MAX_BLOB_BYTES
    } else {
        MAX_BODY
    };
    let prefetched_body: Option<Vec<u8>> = if matches!(
        method,
        http::Method::POST | http::Method::PUT | http::Method::PATCH
    ) {
        Some(read_body_bytes(req, body_cap).await?)
    } else {
        None
    };

    // Authenticated per-account endpoints (getSession, refreshSession,
    // get/putPreferences) carry no repo param — the account is the bearer token's `sub`. On the shared host
    // decode the DID from the token (for routing only; the DO re-verifies the
    // token, so an unverified DID just routes a bad token to a DO that rejects
    // it) and resolve it to the account's hostname.
    if host == zone_suffix {
        let is_auth = routes_by_bearer(path.split('?').next().unwrap_or(""));
        if is_auth {
            if let Some(did) = bearer.as_deref().and_then(jwt_sub) {
                if let Some(h) = session_target(&env, &did, &zone_suffix).await {
                    target_host = h;
                }
            }
        }
    }

    // createSession on the shared host names its account in the body, not Host.
    if host == zone_suffix
        && method == http::Method::POST
        && path
            .split('?')
            .next()
            .unwrap_or("")
            .ends_with("/xrpc/com.atproto.server.createSession")
    {
        if let Some(id) = prefetched_body
            .as_deref()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
            .and_then(|v| {
                v.get("identifier")
                    .and_then(|i| i.as_str())
                    .map(str::to_string)
            })
        {
            if let Some(h) = session_target(&env, &id, &zone_suffix).await {
                target_host = h;
            }
        }
    }

    // --- forward to the target account's PDS -------------------------------
    let namespace = env.durable_object(PDS_BINDING)?;
    let stub = namespace.id_from_name(&target_host)?.get_stub()?;

    // Rebuild the request for the DO. The authority must NOT be this Worker's
    // own hostname: the runtime treats a subrequest to the zone it is serving
    // as a loop and rejects it with error 1042. The stub is already the routing
    // decision, so an opaque internal authority is correct — the DO learns which
    // PDS it is from `X-Stelyph-Host` below, not from the URL.
    let url = format!("https://stelyph.internal{path}");
    let mut init = RequestInit::new();
    init.with_method(match method {
        http::Method::POST => Method::Post,
        http::Method::PUT => Method::Put,
        http::Method::DELETE => Method::Delete,
        http::Method::PATCH => Method::Patch,
        http::Method::HEAD => Method::Head,
        http::Method::OPTIONS => Method::Options,
        _ => Method::Get,
    });

    // The DO needs the target hostname (the account being addressed, which may
    // differ from the request Host on the shared host) to resolve handles and
    // identity, since the opaque forwarding URL has thrown it away.
    let headers = Headers::new();
    headers.set("X-Stelyph-Host", &target_host)?;
    // Forward the bearer token, or authenticated endpoints (getSession,
    // get/putPreferences) would reach the DO stripped of their credential and
    // always 401. The opaque forwarding request otherwise carries no headers.
    if let Some(b) = &bearer {
        headers.set("authorization", &format!("Bearer {b}"))?;
    }
    // Likewise the content type: the DO stores it as the blob's mimeType.
    if let Some(ct) = &content_type {
        headers.set("content-type", ct)?;
    }
    init.with_headers(headers);

    // Forward the body too. Discovery is all GET, so this went unnoticed until
    // there was a POST worth forwarding. If it was already read (createSession
    // routing above), reuse it rather than draining the stream twice.
    if matches!(
        method,
        http::Method::POST | http::Method::PUT | http::Method::PATCH
    ) {
        if let Some(body) = prefetched_body {
            init.with_body(Some(body.into()));
        }
    }

    let forwarded = Request::new_with_init(&url, &init)?;
    let resp = stub.fetch_with_request(forwarded).await?;
    resp.try_into()
}

/// Whether a request to the shared host reaches its account by the bearer
/// token's `sub` rather than by a param or the body.
///
/// These methods name no account anywhere the router may trust, so without the
/// token they would land on the shared host's own object, which holds no
/// account, and fail for every user.
fn routes_by_bearer(route: &str) -> bool {
    matches!(
        route,
        "/xrpc/com.atproto.server.getSession"
            // A refresh token carries the same `sub`; the DO verifies it.
            | "/xrpc/com.atproto.server.refreshSession"
            | "/xrpc/app.bsky.actor.getPreferences"
            | "/xrpc/app.bsky.actor.putPreferences"
            // A repo write names its repo in the body, but the body is not
            // trusted for routing: the token's `sub` decides which DO it
            // reaches, and the DO re-checks that `repo` matches.
            | "/xrpc/com.atproto.repo.createRecord"
            // An upload names no account at all -- its body is raw bytes --
            // so the token is the only thing that can say whose blob it is.
            | "/xrpc/com.atproto.repo.uploadBlob"
            // Same reasoning as createRecord: the token picks the DO, and
            // the handler rejects a `repo` that disagrees with it.
            | "/xrpc/com.atproto.repo.putRecord"
            | "/xrpc/com.atproto.repo.deleteRecord"
            | "/xrpc/com.atproto.repo.applyWrites"
    ) || route.starts_with("/xrpc/app.bsky.")
        || route.starts_with("/xrpc/chat.bsky.")
}

/// The `sub` (DID) from a JWT payload, WITHOUT verifying the signature.
///
/// For routing only: the DO re-verifies the token, so a forged `sub` merely
/// routes a bad token to a DO that rejects it. This avoids the front Worker
/// needing the JWT secret just to pick a destination.
fn jwt_sub(token: &str) -> Option<String> {
    let payload_b64 = token.split('.').nth(1)?;
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(payload_b64.as_bytes())
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v.get("sub").and_then(|s| s.as_str()).map(str::to_string)
}

/// The account hostname for a createSession `identifier` (handle or DID), on the
/// shared host. Handle is the hostname; DID resolves via the registry.
async fn session_target(env: &Env, identifier: &str, zone_suffix: &str) -> Option<String> {
    let id = identifier.to_ascii_lowercase();
    if id.starts_with("did:") {
        let registry = registry_stub(env).ok()?;
        let res = call_do(&registry, "/resolve-did", serde_json::json!({ "did": id }))
            .await
            .ok()?;
        let label = res.get("label").and_then(|v| v.as_str())?;
        Some(format!("{label}.{zone_suffix}"))
    } else if id.ends_with(&format!(".{zone_suffix}")) {
        Some(id)
    } else {
        // A bare handle label like "c91" — compose it under the zone.
        Some(format!("{id}.{zone_suffix}"))
    }
}

/// For a repo-scoped XRPC path on the shared host, the hostname of the account
/// its `repo` parameter names — or `None` if the path is not repo-scoped or the
/// target cannot be resolved (in which case the caller falls back to the shared
/// host, whose DO will return a proper not-found).
///
/// The `repo` identifier is either a handle (already a hostname here, used
/// directly) or a DID (resolved to its label via the registry). This is the one
/// place the shared host fans a flat XRPC surface back out to per-account DOs.
async fn repo_scoped_target(env: &Env, path: &str, zone_suffix: &str) -> Option<String> {
    // These are the read methods that carry a `repo`/`did` identifier. Writes
    // are authenticated per-account and not served on the shared host.
    const REPO_SCOPED: &[&str] = &[
        "/xrpc/com.atproto.repo.getRecord",
        "/xrpc/com.atproto.repo.listRecords",
        "/xrpc/com.atproto.repo.describeRepo",
        "/xrpc/com.atproto.sync.getRepo",
        "/xrpc/com.atproto.sync.getLatestCommit",
        "/xrpc/com.atproto.sync.getBlob",
        "/xrpc/com.atproto.sync.listBlobs",
    ];
    let (route, query) = path.split_once('?')?;
    if !REPO_SCOPED.contains(&route) {
        return None;
    }
    // `repo` for repo.* methods, `did` for sync.* methods.
    let ident = query_param(query, "repo").or_else(|| query_param(query, "did"))?;

    if ident.starts_with("did:") {
        // Resolve DID → label via the registry, then compose the hostname.
        let registry = registry_stub(env).ok()?;
        let res = call_do(
            &registry,
            "/resolve-did",
            serde_json::json!({ "did": ident }),
        )
        .await
        .ok()?;
        let label = res.get("label").and_then(|v| v.as_str())?;
        Some(format!("{label}.{zone_suffix}"))
    } else {
        // A handle. Accept it only if it is under this deployment's zone, so the
        // shared host cannot be used to address arbitrary external hosts.
        let h = ident.to_ascii_lowercase();
        if h.ends_with(&format!(".{zone_suffix}")) {
            Some(h)
        } else {
            None
        }
    }
}

/// For `resolveHandle` on the shared host, the hostname of the account its
/// `handle` parameter names — or `None` if the path is not `resolveHandle` or
/// the handle is not one this deployment could host.
///
/// Unlike [`repo_scoped_target`] the identifier is always a handle and never a
/// DID — turning a handle into a DID is the very thing the caller is asking for
/// — so there is no registry lookup to do. A handle outside this zone yields
/// `None` and so falls back to the shared host's own object, which holds no
/// account and answers `HandleNotFound`. That is the right answer: this PDS has
/// no authority to resolve handles it does not host, and guessing would let the
/// shared host be used as an open resolver for arbitrary external names.
fn resolve_handle_target(path: &str, zone_suffix: &str) -> Option<String> {
    let (route, query) = path.split_once('?')?;
    if route != "/xrpc/com.atproto.identity.resolveHandle" {
        return None;
    }
    let handle = query_param(query, "handle")?.to_ascii_lowercase();
    handle
        .ends_with(&format!(".{zone_suffix}"))
        .then_some(handle)
}

/// Extract a query parameter value (percent-decoding the value).
fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            Some(percent_decode(&v.replace('+', " ")))
        } else {
            None
        }
    })
}

/// Percent-decode a query value.
///
/// Without this a caller that encodes a DID — `did%3Aplc%3A…`, which is legal
/// and what a URL builder produces by default — never resolves to an account,
/// and every repo-scoped read 404s. The colon in a DID makes this the common
/// case rather than an edge one.
///
/// Invalid escapes are left as written rather than dropped: a stray `%` in a
/// handle should fail to match a record, not silently become a different
/// string that might match another.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(b) = hex {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    // Percent-encoding carries arbitrary bytes; anything that is not valid
    // UTF-8 was not a string we could have matched anyway.
    String::from_utf8_lossy(&out).into_owned()
}

/// Handles are created under this suffix, e.g. `pds.example.net`.
fn zone_suffix(env: &Env) -> String {
    env.var("PDS_ZONE_SUFFIX")
        .map(|v| v.to_string())
        .unwrap_or_else(|_| "invalid".to_string())
}

/// Where the registration page and `createAccount` are served, from
/// `PDS_SIGNUP_HOST`.
///
/// Falls back to the zone suffix, which is the natural choice when nothing else
/// occupies it. On spirallex.com something does — `pds.spirallex.com` runs
/// another app — so the deployed value is a label underneath instead.
fn signup_host(env: &Env) -> Option<String> {
    env.var("PDS_SIGNUP_HOST").ok().map(|v| v.to_string())
}

/// Whether this host serves the registration surface.
///
/// Three hosts qualify:
///   - the zone suffix itself (`pds.spirallex.com`) — the natural landing page,
///     served here once its route points at this Worker;
///   - the configured `PDS_SIGNUP_HOST` (e.g. `signup.pds.spirallex.com`), kept
///     working so existing clients are not broken by the landing page moving;
///   - `*.workers.dev`, the only host that works before any custom DNS/cert,
///     which makes it the one place the flow can always be smoke-tested.
fn is_signup_host(host: &str, zone_suffix: &str, configured: Option<&str>) -> bool {
    host == zone_suffix || configured == Some(host) || host.ends_with(".workers.dev")
}

/// Drain a request body into a string.
///
/// Capped rather than unbounded: this runs before any authentication, so the
/// body size is whatever an anonymous caller chose to send, and a Workers
/// isolate has a hard memory ceiling it would otherwise be trivial to reach.
const MAX_BODY: usize = 64 * 1024;

async fn read_body(req: HttpRequest) -> Result<String> {
    let buf = read_body_bytes(req, MAX_BODY).await?;
    String::from_utf8(buf).map_err(|_| Error::RustError("request body was not UTF-8".into()))
}

/// Drain a request body into bytes, capped at `max`.
///
/// Bytes rather than text: `uploadBlob` posts arbitrary binary, so decoding
/// every body as UTF-8 would reject a PNG outright. Only the handlers that
/// actually parse JSON convert, and they do it themselves.
async fn read_body_bytes(req: HttpRequest, max: usize) -> Result<Vec<u8>> {
    use futures_util::StreamExt;

    let mut body = req.into_body();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = body.next().await {
        let chunk = chunk?;
        if buf.len() + chunk.len() > max {
            return Err(Error::RustError("request body too large".into()));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn json_error(status: u16, error: &str, message: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({
        "error": error,
        "message": message,
    }))?
    .with_status(status))
}

fn registry_stub(env: &Env) -> Result<Stub> {
    env.durable_object(REGISTRY_BINDING)?
        .id_from_name(registry::REGISTRY_DO_NAME)?
        .get_stub()
}

fn sequencer_stub(env: &Env) -> Result<Stub> {
    env.durable_object(SEQUENCER_BINDING)?
        .id_from_name(sequencer::SEQUENCER_DO_NAME)?
        .get_stub()
}

/// POST a JSON body to a Durable Object stub and read the JSON back.
async fn call_do(stub: &Stub, path: &str, body: serde_json::Value) -> Result<serde_json::Value> {
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.to_string().into()));
    let req = Request::new_with_init(&format!("https://stelyph.internal{path}"), &init)?;
    let mut resp = stub.fetch_with_request(req).await?;
    resp.json().await
}

/// Same, but addressed to a per-PDS object, which needs to be told its hostname.
async fn call_pds_do(
    env: &Env,
    hostname: &str,
    path: &str,
    body: serde_json::Value,
) -> Result<serde_json::Value> {
    let stub = env
        .durable_object(PDS_BINDING)?
        .id_from_name(hostname)?
        .get_stub()?;
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    headers.set("X-Stelyph-Host", hostname)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.to_string().into()));
    let req = Request::new_with_init(&format!("https://stelyph.internal{path}"), &init)?;
    let mut resp = stub.fetch_with_request(req).await?;
    resp.json().await
}

/// `POST /_stelyph/admin/invite` — mint an invite code.
///
/// Registration is invite-gated, so without this nothing can ever be created:
/// the registry starts empty and there is no other path that writes to
/// `invites`. It is the operator's only door in.
///
/// Guarded by `PDS_ADMIN_TOKEN`, compared in constant time. A short-circuiting
/// `==` on a secret is a timing oracle, and this endpoint is reachable by anyone
/// who can reach the Worker.
async fn mint_invite(env: &Env, presented: &str, body: &str) -> Result<Response> {
    let Ok(expected) = env.secret("PDS_ADMIN_TOKEN") else {
        return json_error(503, "NotConfigured", "Invites are not configured.");
    };
    if !constant_time_eq(presented.as_bytes(), expected.to_string().as_bytes()) {
        // Deliberately indistinguishable from a missing header: an attacker
        // should not learn that a token was well-formed but wrong.
        return json_error(401, "Unauthorized", "Not authorized.");
    }

    #[derive(serde::Deserialize)]
    struct Req {
        code: String,
        #[serde(default = "default_uses")]
        uses: i64,
    }
    fn default_uses() -> i64 {
        1
    }

    let req: Req = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return json_error(400, "InvalidRequest", "Expected {\"code\", \"uses\"}."),
    };
    // `uses: 0` is how a code is revoked — the registry treats a code with no
    // remaining uses as invalid, so setting it to zero withdraws an invite that
    // has already been handed out. Negative is meaningless and rejected.
    if req.code.trim().is_empty() || req.uses < 0 {
        return json_error(
            400,
            "InvalidRequest",
            "A code and a non-negative use count.",
        );
    }

    let stub = registry_stub(env)?;
    call_do(
        &stub,
        "/invite",
        serde_json::json!({ "code": req.code, "uses": req.uses }),
    )
    .await?;
    Response::from_json(&serde_json::json!({ "ok": true, "code": req.code, "uses": req.uses }))
}

/// `POST /_stelyph/admin/firehose-inject` — push a synthetic commit into the
/// sequencer, for verifying the firehose end to end.
///
/// A stand-in for the account-DO → sequencer path that will feed it for real
/// once the write path (createRecord) lands on the Worker; the sequencer treats
/// this identically. Admin-gated because it writes to the PDS-wide log.
async fn firehose_inject(env: &Env, presented: &str, body: &str) -> Result<Response> {
    let Ok(expected) = env.secret("PDS_ADMIN_TOKEN") else {
        return json_error(503, "NotConfigured", "Admin actions are not configured.");
    };
    if !constant_time_eq(presented.as_bytes(), expected.to_string().as_bytes()) {
        return json_error(401, "Unauthorized", "Not authorized.");
    }
    let payload: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return json_error(400, "InvalidRequest", "Malformed body."),
    };
    let stub = sequencer_stub(env)?;
    let res = call_do(&stub, "/_test-inject", payload).await?;
    Response::from_json(&res)
}

/// Compare two byte strings without an early exit.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `POST /_stelyph/admin/delete-account` — tear down an account.
///
/// Wipes the account's data from its Durable Object and frees its handle in the
/// registry. The DID stays on the PLC ledger — it is immutable and can only be
/// tombstoned (with the rotation key, which this deletes), so a deleted account
/// leaves an orphaned DID pointing at nothing. That is inherent to did:plc, not
/// a shortcut here.
async fn delete_account(
    env: &Env,
    zone_suffix: &str,
    presented: &str,
    body: &str,
) -> Result<Response> {
    let Ok(expected) = env.secret("PDS_ADMIN_TOKEN") else {
        return json_error(503, "NotConfigured", "Admin actions are not configured.");
    };
    if !constant_time_eq(presented.as_bytes(), expected.to_string().as_bytes()) {
        return json_error(401, "Unauthorized", "Not authorized.");
    }

    #[derive(serde::Deserialize)]
    struct Req {
        handle: String,
    }
    let req: Req = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return json_error(400, "InvalidRequest", "Expected {\"handle\"}."),
    };
    let handle = req.handle.trim().to_ascii_lowercase();
    let suffix = format!(".{zone_suffix}");
    let Some(label) = handle.strip_suffix(&suffix) else {
        return json_error(
            400,
            "UnsupportedDomain",
            &format!("Handles end in {suffix}"),
        );
    };

    // Wipe the account's own Durable Object.
    let wiped = call_pds_do(
        env,
        &handle,
        "/_stelyph/delete-account",
        serde_json::json!({}),
    )
    .await?;
    let did = wiped
        .get("did")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    // Free the handle regardless of whether an account row was present — the
    // reservation must not outlive the account.
    let registry = registry_stub(env)?;
    let _ = call_do(
        &registry,
        "/force-release",
        serde_json::json!({ "label": label }),
    )
    .await;

    Response::from_json(&serde_json::json!({
        "ok": wiped.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
        "handle": handle,
        "did": did,
        "note": "handle freed; DID remains on the PLC ledger (immutable)",
    }))
}

/// `POST /register/check` — live availability for the handle field.
///
/// Advisory only. It answers a keystroke, and the answer can be stale by the
/// time the form is submitted; `create_account` re-checks under the reservation
/// and is the only authority.
async fn check_handle(env: &Env, body: &str) -> Result<Response> {
    let input: register::CheckInput = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return json_error(400, "InvalidRequest", "Expected a JSON body with a label."),
    };
    let label = input.label.trim().to_ascii_lowercase();

    if let Err(msg) = register::validate_label(&label) {
        return Response::from_json(&serde_json::json!({
            "available": false,
            "message": msg,
        }));
    }

    let stub = registry_stub(env)?;
    let res = call_do(&stub, "/check", serde_json::json!({ "label": label })).await?;
    let available = res
        .get("available")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    Response::from_json(&serde_json::json!({
        "available": available,
        "message": if available { "Available" } else { "That one's taken. Try another." },
    }))
}

/// Whether this deployment lets anyone register without an invite.
///
/// Off unless `PDS_OPEN_REGISTRATION` is exactly `"true"`. A typo or an unset
/// var leaves the gate up, which is the safe direction to fail.
fn open_registration(env: &Env) -> bool {
    env.var("PDS_OPEN_REGISTRATION")
        .map(|v| v.to_string() == "true")
        .unwrap_or(false)
}

/// `POST /xrpc/com.atproto.server.createAccount`.
///
/// Order matters and is the whole design:
///
/// 1. reserve the label (burning an invite unless registration is open),
///    atomically, in the registry;
/// 2. provision the account in its own object, which writes the DID to a public
///    ledger and is the step that cannot be undone;
/// 3. bind the DID to the reservation.
///
/// If step 2 fails the reservation is released and the invite comes back, so a
/// failed signup costs the person nothing. If step 3 fails the account exists
/// and works — the reservation simply stays `reserved`, which still blocks the
/// label. Failing in that direction is deliberate: a label that is held but
/// unbound is a housekeeping problem, whereas a label released while an identity
/// for it exists on the ledger would let a second person claim a handle that
/// already resolves to someone else.
async fn create_account(env: &Env, zone_suffix: &str, body: &str) -> Result<Response> {
    let input: register::CreateAccountInput = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return json_error(400, "InvalidRequest", "Malformed request body."),
    };

    let handle = input.handle.trim().to_ascii_lowercase();
    let suffix = format!(".{zone_suffix}");
    let Some(label) = handle.strip_suffix(&suffix) else {
        return json_error(
            400,
            "UnsupportedDomain",
            &format!("Handles here end in {suffix}"),
        );
    };
    if let Err(msg) = register::validate_label(label) {
        return json_error(400, "InvalidHandle", msg);
    }

    let password = input.password.unwrap_or_default();
    if password.len() < 8 {
        return json_error(
            400,
            "InvalidRequest",
            "Password must be at least 8 characters.",
        );
    }

    // Step 1 — the gate (or, in open mode, just the reservation).
    let open = open_registration(env);
    let registry = registry_stub(env)?;
    let claim = call_do(
        &registry,
        "/claim",
        serde_json::json!({ "label": label, "invite_code": input.invite_code, "open": open }),
    )
    .await?;
    if !claim.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let code = claim
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("InvalidRequest");
        let message = match code {
            "HandleNotAvailable" => "That one's taken. Try another.",
            "InvalidInviteCode" => "That invite code isn't valid.",
            _ => "Could not reserve that handle.",
        };
        return json_error(400, code, message);
    }

    // Step 2 — the point of no return.
    let provisioned = call_pds_do(
        env,
        &handle,
        "/_stelyph/provision",
        serde_json::json!({
            "handle": handle,
            "email": input.email,
            "password": password,
        }),
    )
    .await;

    let provisioned = match provisioned {
        Ok(v) if v.get("ok").and_then(|b| b.as_bool()).unwrap_or(false) => v,
        other => {
            // Give the label and the invite back.
            let _ = call_do(&registry, "/release", serde_json::json!({ "label": label })).await;
            let (code, message) = match &other {
                Ok(v) => (
                    v.get("error")
                        .and_then(|s| s.as_str())
                        .unwrap_or("InternalError")
                        .to_string(),
                    v.get("message")
                        .and_then(|s| s.as_str())
                        .unwrap_or("Could not create the account.")
                        .to_string(),
                ),
                Err(_) => (
                    "InternalError".to_string(),
                    "Could not create the account.".to_string(),
                ),
            };
            return json_error(400, &code, &message);
        }
    };

    let did = provisioned
        .get("did")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    // Step 3 — bind. Best effort by design; see the note above.
    let _ = call_do(
        &registry,
        "/bind",
        serde_json::json!({ "label": label, "did": did }),
    )
    .await;

    Response::from_json(&register::CreateAccountResponse {
        access_jwt: provisioned
            .get("accessJwt")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        refresh_jwt: provisioned
            .get("refreshJwt")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        handle,
        did,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DID contains colons, so an encoded one is the common case, not an
    /// exotic one. Before this decoded, every such read 404'd.
    #[test]
    fn query_param_decodes_percent_escapes() {
        let q = "did=did%3Aplc%3Aabc123&cid=bafy";
        assert_eq!(query_param(q, "did").as_deref(), Some("did:plc:abc123"));
        assert_eq!(query_param(q, "cid").as_deref(), Some("bafy"));
    }

    #[test]
    fn query_param_still_handles_plus_and_plain_values() {
        let q = "handle=alice.example.com&q=hello+world";
        assert_eq!(
            query_param(q, "handle").as_deref(),
            Some("alice.example.com")
        );
        assert_eq!(query_param(q, "q").as_deref(), Some("hello world"));
    }

    /// A malformed escape is left alone rather than dropped: turning `%zz` into
    /// something else could match a record the caller never asked for.
    #[test]
    fn query_param_leaves_invalid_escapes_intact() {
        assert_eq!(query_param("a=100%zz", "a").as_deref(), Some("100%zz"));
        assert_eq!(
            query_param("a=trailing%", "a").as_deref(),
            Some("trailing%")
        );
    }

    /// refreshSession carries no account but its token, like getSession. On
    /// the shared host it must follow the token's `sub`, or every refresh lands
    /// on the shared object, which holds no account, and is refused.
    #[test]
    fn refresh_session_routes_by_the_token_like_get_session() {
        assert!(routes_by_bearer("/xrpc/com.atproto.server.refreshSession"));
        assert!(routes_by_bearer("/xrpc/com.atproto.server.getSession"));
        // createSession routes by its body's `identifier` instead, and public
        // reads by their params.
        assert!(!routes_by_bearer("/xrpc/com.atproto.server.createSession"));
        assert!(!routes_by_bearer("/xrpc/com.atproto.repo.getRecord"));
    }

    use super::resolve_handle_target;

    const ZONE: &str = "pds.spirallex.com";

    /// The case that was broken: the shared host must fan a `resolveHandle` out
    /// to the named account's own object, since its own holds no account.
    #[test]
    fn routes_to_the_account_named_by_the_handle_param() {
        let path = "/xrpc/com.atproto.identity.resolveHandle?handle=web1.pds.spirallex.com";
        assert_eq!(
            resolve_handle_target(path, ZONE).as_deref(),
            Some("web1.pds.spirallex.com")
        );
    }

    #[test]
    fn uppercase_handles_normalize_to_the_same_object() {
        let path = "/xrpc/com.atproto.identity.resolveHandle?handle=WEB1.PDS.Spirallex.com";
        assert_eq!(
            resolve_handle_target(path, ZONE).as_deref(),
            Some("web1.pds.spirallex.com")
        );
    }

    /// The open-resolver guard. Falling back to `None` lands the request on the
    /// shared host's object, which answers HandleNotFound — this PDS must not
    /// resolve names it does not host.
    #[test]
    fn refuses_handles_outside_the_zone() {
        for foreign in [
            "alice.bsky.social",
            "pds.spirallex.com.evil.example",
            "pds.spirallex.com",
        ] {
            let path = format!("/xrpc/com.atproto.identity.resolveHandle?handle={foreign}");
            assert_eq!(
                resolve_handle_target(&path, ZONE),
                None,
                "should not have routed {foreign}"
            );
        }
    }

    #[test]
    fn ignores_other_paths_and_a_missing_handle() {
        assert_eq!(
            resolve_handle_target(
                "/xrpc/com.atproto.repo.getRecord?repo=web1.pds.spirallex.com",
                ZONE
            ),
            None
        );
        // No query string at all, and a query without `handle`.
        assert_eq!(
            resolve_handle_target("/xrpc/com.atproto.identity.resolveHandle", ZONE),
            None
        );
        assert_eq!(
            resolve_handle_target("/xrpc/com.atproto.identity.resolveHandle?foo=bar", ZONE),
            None
        );
    }
}
