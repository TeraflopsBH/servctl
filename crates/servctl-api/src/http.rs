//! Authenticated loopback HTTP transport (ADR-0014, M6).
//!
//! Axum-based HTTP frontend. Clients authenticate with a bearer token read
//! from an owner-only token file; every request is forwarded over protected
//! Unix IPC and re-authorized by the separate root executor. The executor
//! derives mutation and journal policy from the frontend peer UID, never from
//! a request field. Local mutation-capable requests use the `api-operator`
//! principal; read-only frontends use their own read-only principal.
//!
//! The frontend does not construct an `Executor` or a backend command runner.
//! Blocking IPC workers perform socket I/O, while the root executor remains
//! sequential on its own thread. This preserves the !Send backend constraint
//! and keeps native execution out of the network-facing process.
//!
//! Hardening (see docs/security/remote-api-review.md):
//! - SHA-256-based constant-time token comparison with no length leak (T7);
//! - the token file is re-read and re-validated on every request, so tokens
//!   rotate without restart; symlinked, group/other-accessible, or
//!   foreign-owned token files are refused, and tokens are zeroized after
//!   use (T7);
//! - structured auth event logging to stderr with the peer address and
//!   never tokens or request bodies (T7);
//! - per-client fixed-window rate limiting applied BEFORE authentication, so
//!   unauthenticated peers are throttled too;
//! - axum DefaultBodyLimit plus an explicit 64 KiB body check (T5/T6) and a
//!   1 MiB response cap mirroring the socket transport;
//! - a pending-request bound and an execution wait timeout as defense in
//!   depth. Native backend commands are deadline-bounded (30-600 s); the
//!   wait bound covers the sequential busy window and late outcomes are
//!   reported as non-retryable `outcome_unknown`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Router, middleware};
use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use servctl_core::{Config, Envelope, ErrorCode, ServctlError};
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, oneshot};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::{ApiRequest, MAX_RESPONSE_BYTES};
#[cfg(test)]
use crate::{Executor, operator_principal};

pub const HTTP_MAX_BODY_BYTES: usize = 64 * 1024;
pub const HTTP_DEFAULT_RATE_LIMIT_PER_MINUTE: u32 = 60;
pub const HTTP_RATE_WINDOW: Duration = Duration::from_secs(60);
pub const HTTP_MAX_PENDING_REQUESTS: usize = 8;
pub const MIN_TOKEN_LENGTH: usize = 32;
/// Upper bound for one forwarded execution wait. It covers the sequential
/// executor's bounded busy window; a late result is reported as
/// `outcome_unknown`, never as a clean retryable failure.
pub const HTTP_EXECUTION_TIMEOUT: Duration = crate::EXECUTOR_BUSY_TIMEOUT;
/// Maximum tracked per-client rate-limit buckets before idle entries are
/// pruned.
const MAX_RATE_BUCKETS: usize = 4096;

/// One request forwarded to the executor IPC loop.
pub struct HttpRequestMessage {
    pub payload: Vec<u8>,
    pub respond: oneshot::Sender<HttpExecutorResponse>,
}

/// Executor result together with the HTTP status that should be returned to
/// the client. A queued mutation is accepted with 202; all other executor
/// results retain the existing 200 response behavior.
pub struct HttpExecutorResponse {
    pub status: StatusCode,
    pub payload: Vec<u8>,
}

pub fn executor_channel() -> (
    tokio::sync::mpsc::Sender<HttpRequestMessage>,
    tokio::sync::mpsc::Receiver<HttpRequestMessage>,
) {
    tokio::sync::mpsc::channel(HTTP_MAX_PENDING_REQUESTS)
}

/// Forward HTTP requests to the root executor over its protected IPC socket.
/// Blocking Unix-socket I/O runs in blocking workers; no `Executor` value is
/// created or moved by the frontend.
pub async fn run_ipc_executor_loop(
    socket_path: PathBuf,
    mut receiver: tokio::sync::mpsc::Receiver<HttpRequestMessage>,
) {
    while let Some(message) = receiver.recv().await {
        let HttpRequestMessage { payload, respond } = message;
        let socket_path = socket_path.clone();
        let response =
            tokio::task::spawn_blocking(move || handle_ipc_payload(socket_path, payload)).await;
        let response = match response {
            Ok(response) => response,
            Err(_) => http_response(
                StatusCode::GATEWAY_TIMEOUT,
                Envelope::err(ServctlError::new(
                    ErrorCode::OutcomeUnknown,
                    "API executor IPC worker failed; request outcome is unknown; inspect durable state before retrying",
                )),
            ),
        };
        let _ = respond.send(response);
    }
}

fn handle_ipc_payload(socket_path: PathBuf, payload: Vec<u8>) -> HttpExecutorResponse {
    let request = match serde_json::from_slice::<ApiRequest>(&payload) {
        Ok(request) => request,
        Err(error) => {
            return http_response(
                StatusCode::OK,
                Envelope::err(ServctlError::invalid_input(format!(
                    "malformed API request: {error}"
                ))),
            );
        }
    };
    match crate::executor::call_executor(&socket_path, &request) {
        Ok(reply) => {
            let status = if reply.queued {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            };
            http_response(status, reply.envelope)
        }
        Err(error) if error.code == ErrorCode::OutcomeUnknown => {
            http_response(StatusCode::GATEWAY_TIMEOUT, Envelope::err(error))
        }
        Err(error) => http_response(StatusCode::SERVICE_UNAVAILABLE, Envelope::err(error)),
    }
}

fn http_response(
    status: StatusCode,
    envelope: Envelope<serde_json::Value>,
) -> HttpExecutorResponse {
    let payload = match serde_json::to_vec(&envelope) {
        Ok(payload) => payload,
        Err(error) => {
            let envelope = Envelope::<serde_json::Value>::err(ServctlError::internal(format!(
                "unable to serialize API response: {error}"
            )));
            serde_json::to_vec(&envelope).unwrap_or_default()
        }
    };
    HttpExecutorResponse {
        status,
        payload: cap_response(payload),
    }
}

/// In-process executor loop retained only for transport unit tests. Production
/// HTTP and HTTPS serving always use `run_ipc_executor_loop` above.
#[cfg(test)]
pub async fn run_executor_loop(
    executor: Executor,
    receiver: tokio::sync::mpsc::Receiver<HttpRequestMessage>,
) {
    run_executor_loop_with_policy(executor, receiver, true).await;
}

#[cfg(test)]
async fn run_executor_loop_with_policy(
    mut executor: Executor,
    mut receiver: tokio::sync::mpsc::Receiver<HttpRequestMessage>,
    allow_mutations: bool,
) {
    loop {
        if executor.has_pending() {
            tokio::select! {
                biased;
                message = receiver.recv() => {
                    match message {
                        Some(message) => handle_executor_message(&mut executor, message, allow_mutations),
                        None => break,
                    }
                }
                _ = tokio::time::sleep(crate::QUEUED_DEQUEUE_GRACE) => {
                    executor.execute_next_queued();
                    continue;
                }
            }
        } else {
            let Some(message) = receiver.recv().await else {
                break;
            };
            handle_executor_message(&mut executor, message, allow_mutations);
        }
    }
}

#[cfg(test)]
fn handle_executor_message(
    executor: &mut Executor,
    message: HttpRequestMessage,
    allow_mutations: bool,
) {
    let (status, envelope) = match serde_json::from_slice::<ApiRequest>(&message.payload) {
        Ok(request) => {
            let execution =
                executor.execute_request_async(&operator_principal(), &request, allow_mutations);
            let status = if execution.queued {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            };
            (status, execution.envelope)
        }
        Err(error) => (
            StatusCode::OK,
            Envelope::<serde_json::Value>::err(ServctlError::invalid_input(format!(
                "malformed API request: {error}"
            ))),
        ),
    };
    let _ = message.respond.send(http_response(status, envelope));
}

/// Mirror the socket transport's response cap (MAX_RESPONSE_BYTES): an
/// oversized executor response is replaced by an error envelope so a single
/// large journal or device list cannot produce an unbounded HTTP response.
fn cap_response(payload: Vec<u8>) -> Vec<u8> {
    if payload.len() <= MAX_RESPONSE_BYTES {
        return payload;
    }
    let envelope = Envelope::<serde_json::Value>::err(ServctlError::new(
        ErrorCode::PartialOrUncertain,
        format!("API response exceeds the {MAX_RESPONSE_BYTES}-byte limit"),
    ));
    serde_json::to_vec(&envelope).unwrap_or_default()
}

/// One fixed-window rate-limit bucket per client address.
struct RateBucket {
    window_start: Instant,
    count: u32,
}

#[derive(Clone)]
pub struct HttpState {
    pub executor: tokio::sync::mpsc::Sender<HttpRequestMessage>,
    /// Bearer token file, re-read and validated on every authentication so
    /// operators can rotate the token without restarting the service.
    pub token_file: PathBuf,
    pub rate_limit_per_minute: u32,
    buckets: Arc<Mutex<HashMap<IpAddr, RateBucket>>>,
    /// Digest of the last seen token, used to log rotation events without
    /// ever logging the token itself.
    last_token_digest: Arc<Mutex<Option<[u8; 32]>>>,
    pending: Arc<Semaphore>,
    /// Whether this state serves remote (non-loopback) traffic. Remote
    /// traffic has additional scope restrictions (ADR-0015): journal reads
    /// are excluded by default and origin/Host checks are enforced.
    pub remote: bool,
    /// Explicit ADR-0015 opt-in for remote journal list/show requests.
    allow_remote_journal_reads: bool,
}

impl HttpState {
    pub fn new(executor: tokio::sync::mpsc::Sender<HttpRequestMessage>, token_file: &Path) -> Self {
        Self::with_rate_limit(executor, token_file, HTTP_DEFAULT_RATE_LIMIT_PER_MINUTE)
    }

    pub fn with_rate_limit(
        executor: tokio::sync::mpsc::Sender<HttpRequestMessage>,
        token_file: &Path,
        rate_limit_per_minute: u32,
    ) -> Self {
        Self::with_rate_limit_and_remote(executor, token_file, rate_limit_per_minute, false)
    }

    pub fn with_rate_limit_and_remote(
        executor: tokio::sync::mpsc::Sender<HttpRequestMessage>,
        token_file: &Path,
        rate_limit_per_minute: u32,
        remote: bool,
    ) -> Self {
        Self {
            executor,
            token_file: token_file.to_path_buf(),
            rate_limit_per_minute,
            buckets: Arc::new(Mutex::new(HashMap::new())),
            last_token_digest: Arc::new(Mutex::new(None)),
            pending: Arc::new(Semaphore::new(HTTP_MAX_PENDING_REQUESTS)),
            remote,
            allow_remote_journal_reads: false,
        }
    }

    /// Apply the operator's explicit remote journal-read policy. The default
    /// remains deny; this builder is used only by the remote TLS listener.
    pub fn with_remote_journal_policy(mut self, allow: bool) -> Self {
        self.allow_remote_journal_reads = allow;
        self
    }

    /// Fixed-window rate limit for one client address. Once the map grows
    /// large, buckets idle for a full window are pruned.
    fn check_rate_limit(&self, client: IpAddr) -> bool {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if buckets.len() >= MAX_RATE_BUCKETS {
            let now = Instant::now();
            buckets.retain(|_, bucket| now.duration_since(bucket.window_start) < HTTP_RATE_WINDOW);
        }
        let bucket = buckets.entry(client).or_insert(RateBucket {
            window_start: Instant::now(),
            count: 0,
        });
        if bucket.window_start.elapsed() >= HTTP_RATE_WINDOW {
            bucket.window_start = Instant::now();
            bucket.count = 0;
        }
        bucket.count += 1;
        bucket.count <= self.rate_limit_per_minute
    }

    /// Read and validate the current token, logging rotation events. The
    /// token is zeroized on drop and never appears in logs.
    fn current_token(&self) -> Result<Zeroizing<String>, ServctlError> {
        let token = read_token_file(&self.token_file)?;
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut last = self
            .last_token_digest
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if last.is_some() && *last != Some(digest) {
            eprintln!(
                "servctl-api: event=auth-token-rotation result=success message=\"bearer token file content changed; reloaded\""
            );
        }
        *last = Some(digest);
        Ok(token)
    }
}

/// Constant-time token comparison (T7). Both inputs are hashed to
/// fixed-length SHA-256 digests before comparison, so comparison time never
/// depends on either input's length or content.
pub fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = Sha256::digest(left.as_bytes());
    let right = Sha256::digest(right.as_bytes());
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn error_response(status: StatusCode, error: ServctlError) -> Response {
    let envelope = Envelope::<serde_json::Value>::err(error);
    let payload = serde_json::to_vec(&envelope).unwrap_or_default();
    (
        status,
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        )],
        payload,
    )
        .into_response()
}

/// Peer address for rate limiting and auth audit logging. Tests and local
/// callers without connection info fall back to the unspecified address.
fn peer_ip(request: &Request<axum::body::Body>) -> IpAddr {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// Structured auth event log: result, reason and peer address only — never
/// tokens or request bodies (T7).
fn auth_log(result: &str, reason: &str, peer: IpAddr) {
    eprintln!("servctl-api: event=auth result={result} reason={reason} peer={peer}");
}

/// Per-client fixed-window rate limiting, applied BEFORE authentication so
/// unauthenticated peers are throttled as well.
async fn rate_limit_middleware(
    State(state): State<HttpState>,
    request: Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    if !state.check_rate_limit(peer_ip(&request)) {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            ServctlError::new(
                ErrorCode::PartialOrUncertain,
                "API rate limit exceeded; retry after the rate window",
            ),
        );
    }
    next.run(request).await
}

/// Bearer-token authentication. The token file is re-read and validated on
/// every request (rotation without restart, zeroized after use); every
/// outcome is logged as a structured auth event with the peer address.
async fn auth_middleware(
    State(state): State<HttpState>,
    request: Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    let peer = peer_ip(&request);
    let Some(token) = bearer_token(request.headers()) else {
        auth_log("failure", "missing-token", peer);
        return error_response(
            StatusCode::UNAUTHORIZED,
            ServctlError::new(ErrorCode::AuthorizationDenied, "missing bearer token"),
        );
    };
    let expected = match state.current_token() {
        Ok(expected) => expected,
        Err(error) => {
            auth_log("failure", "token-unavailable", peer);
            return error_response(StatusCode::SERVICE_UNAVAILABLE, error);
        }
    };
    if !constant_time_eq(token, expected.as_str()) {
        auth_log("failure", "invalid-token", peer);
        return error_response(
            StatusCode::UNAUTHORIZED,
            ServctlError::new(ErrorCode::AuthorizationDenied, "invalid bearer token"),
        );
    }
    auth_log("success", "authenticated", peer);
    next.run(request).await
}

fn authority_host(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        authority.split(':').next().unwrap_or(authority)
    }
}

fn valid_authority(authority: &str) -> bool {
    !authority.is_empty()
        && !authority.contains(['/', '@', '\\'])
        && authority
            .chars()
            .all(|character| !character.is_whitespace())
}

fn loopback_authority(authority: &str) -> bool {
    let host = authority_host(authority)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1")
}

/// Validate a browser Origin against the actual Host authority. Loopback
/// origins are allowed only when both sides are loopback; otherwise the
/// origin authority must exactly match Host. This rejects lookalike hosts
/// such as `localhost.evil.com` and DNS-rebinding Host headers.
fn origin_allowed(headers: &HeaderMap) -> bool {
    let Some(origin) = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Ok(uri) = origin.parse::<axum::http::Uri>() else {
        return false;
    };
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || !matches!(uri.path(), "" | "/")
        || uri.query().is_some()
    {
        return false;
    }
    let Some(origin_authority) = uri.authority() else {
        return false;
    };
    if !valid_authority(origin_authority.as_str()) {
        return false;
    }
    let Some(host) = headers
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    if !valid_authority(host) {
        return false;
    }
    host.eq_ignore_ascii_case(origin_authority.as_str())
        || (loopback_authority(origin_authority.as_str()) && loopback_authority(host))
}

/// Remote scope enforcement (ADR-0015). Applies only when the state
/// serves remote traffic (`remote = true`):
/// - Journal reads (`/v1/operations`, `/v1/operations/{id}`) are excluded
///   from the default remote scope unless `allow_remote_journal_reads` is
///   set in the configuration.
/// - Origin and Host header checks provide CSRF protection for remote
///   browser-based clients.
async fn remote_scope_middleware(
    State(state): State<HttpState>,
    request: Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    if !state.remote {
        return next.run(request).await;
    }
    let path = request.uri().path();
    // Journal reads are excluded from the default remote scope. An explicit
    // operator opt-in allows them while preserving authentication and the
    // origin/Host checks below.
    let is_journal_read = request.method() == axum::http::Method::GET
        && (path == "/v1/operations" || path.starts_with("/v1/operations/"));
    if is_journal_read && !state.allow_remote_journal_reads {
        auth_log("failure", "remote-journal-read-refused", peer_ip(&request));
        return error_response(
            StatusCode::FORBIDDEN,
            ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "remote journal reads are excluded from the default remote scope; set remote_tls.allow_remote_journal_reads = true to opt in (ADR-0015)",
            ),
        );
    }
    // Origin/Host check for CSRF protection on remote traffic. Requests
    // without an Origin header are non-browser clients and skip this check.
    if request.headers().contains_key(axum::http::header::ORIGIN)
        && !origin_allowed(request.headers())
    {
        auth_log("failure", "origin-refused", peer_ip(&request));
        return error_response(
            StatusCode::FORBIDDEN,
            ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "cross-origin or mismatched Host request refused on remote transport (ADR-0015)",
            ),
        );
    }
    next.run(request).await
}

/// Forward one raw JSON request to the executor IPC loop and await the
/// serialized response. Transport-level failures never reach the executor.
/// Rate limiting already ran in the rate-limit middleware before
/// authentication.
async fn forward(state: &HttpState, payload: Vec<u8>) -> Result<HttpExecutorResponse, Response> {
    if payload.len() > HTTP_MAX_BODY_BYTES {
        return Err(error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            ServctlError::invalid_input("request body exceeds the size limit"),
        ));
    }
    let pending = state.pending.clone();
    let Ok(_permit) = pending.try_acquire() else {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ServctlError::new(
                ErrorCode::LockBusy,
                "too many pending API requests; retry later",
            ),
        ));
    };
    let (respond, receiver) = oneshot::channel();
    if state
        .executor
        .send(HttpRequestMessage { payload, respond })
        .await
        .is_err()
    {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ServctlError::new(ErrorCode::StateUnavailable, "API executor is unavailable"),
        ));
    }
    // Defense-in-depth wait bound (see HTTP_EXECUTION_TIMEOUT): native
    // backend commands are deadline-bounded, and the bound covers the
    // sequential busy window. On timeout the request outcome is unknown and
    // must be checked in the durable journal before any retry.
    match tokio::time::timeout(HTTP_EXECUTION_TIMEOUT, receiver).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(_)) => Err(error_response(
            StatusCode::GATEWAY_TIMEOUT,
            ServctlError::new(
                ErrorCode::OutcomeUnknown,
                "API executor dropped the request; outcome is unknown; inspect durable state before retrying",
            ),
        )),
        Err(_) => Err(error_response(
            StatusCode::GATEWAY_TIMEOUT,
            ServctlError::new(
                ErrorCode::OutcomeUnknown,
                "API execution wait timed out; request outcome is unknown; inspect durable state before retrying",
            ),
        )),
    }
}

fn json_response(response: HttpExecutorResponse) -> Response {
    (
        response.status,
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        )],
        response.payload,
    )
        .into_response()
}

async fn execute_handler(State(state): State<HttpState>, body: Bytes) -> Response {
    match forward(&state, body.to_vec()).await {
        Ok(payload) => json_response(payload),
        Err(response) => response,
    }
}

async fn operations_list_handler(State(state): State<HttpState>) -> Response {
    match forward(&state, operations_request("operations.list")).await {
        Ok(payload) => json_response(payload),
        Err(response) => response,
    }
}

async fn operations_show_handler(
    State(state): State<HttpState>,
    axum::extract::Path(operation_id): axum::extract::Path<String>,
) -> Response {
    let mut parameters = std::collections::BTreeMap::new();
    parameters.insert(
        "operation_id".to_string(),
        serde_json::Value::String(operation_id),
    );
    match forward(
        &state,
        operations_request_with("operations.show", parameters),
    )
    .await
    {
        Ok(payload) => json_response(payload),
        Err(response) => response,
    }
}

async fn operations_cancel_handler(
    State(state): State<HttpState>,
    axum::extract::Path(operation_id): axum::extract::Path<String>,
) -> Response {
    let mut parameters = std::collections::BTreeMap::new();
    parameters.insert(
        "operation_id".to_string(),
        serde_json::Value::String(operation_id),
    );
    match forward(
        &state,
        operations_request_with("operations.cancel", parameters),
    )
    .await
    {
        Ok(response) => json_response(response),
        Err(response) => response,
    }
}

fn operations_request(operation: &str) -> Vec<u8> {
    operations_request_with(operation, std::collections::BTreeMap::new())
}

fn operations_request_with(
    operation: &str,
    parameters: std::collections::BTreeMap<String, serde_json::Value>,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schema_version": crate::API_SCHEMA_VERSION,
        "operation": operation,
        "parameters": parameters,
    }))
    .unwrap_or_default()
}

pub fn router(state: HttpState) -> Router {
    let remote = state.remote;
    let state_clone = state.clone();
    let mut router = Router::new()
        .route("/v1/execute", post(execute_handler))
        .route("/v1/operations", get(operations_list_handler))
        .route("/v1/operations/{id}", get(operations_show_handler))
        .route(
            "/v1/operations/{id}/cancel",
            post(operations_cancel_handler),
        )
        // axum-level body cap; forward() re-checks explicitly as well.
        .layer(DefaultBodyLimit::max(HTTP_MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        // Added last, therefore outermost: rate limiting runs before auth.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .with_state(state);
    if remote {
        router = router.layer(middleware::from_fn_with_state(
            state_clone,
            remote_scope_middleware,
        ));
    }
    router
}

/// Validate the listen address: loopback only, never a root network listener
/// on other interfaces (T9).
pub fn validate_listen_addr(listen: &str) -> Result<SocketAddr, ServctlError> {
    let address: SocketAddr = listen
        .parse()
        .map_err(|error| ServctlError::invalid_input(format!("invalid listen address: {error}")))?;
    if !address.ip().is_loopback() {
        return Err(ServctlError::invalid_input(
            "the HTTP API must bind to a loopback address; remote listeners require the separate remote-TLS gate",
        ));
    }
    Ok(address)
}

/// Read and validate the bearer token file. The file must be a regular file,
/// not a symlink, not accessible by group or others, owned by root or the
/// serving user, and hold a token of at least 32 characters without control
/// characters (T7). The returned token is zeroized on drop.
pub fn read_token_file(path: &Path) -> Result<Zeroizing<String>, ServctlError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!("unable to read API token file {}: {error}", path.display()),
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            "API token path must be a regular file, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "API token file must not be accessible by group or others (mode 0600 required)",
            ));
        }
        let owner = metadata.uid();
        // Safe: geteuid takes no arguments and has no failure modes.
        let current = unsafe { libc::geteuid() };
        if owner != 0 && owner != current {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "API token file must be owned by root or the serving user",
            ));
        }
    }
    let token = std::fs::read_to_string(path)
        .map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to read API token file: {error}"),
            )
        })?
        .trim()
        .to_string();
    if token.len() < MIN_TOKEN_LENGTH {
        return Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            format!("API token must be at least {MIN_TOKEN_LENGTH} characters"),
        ));
    }
    if token.chars().any(|character| character.is_control()) {
        return Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "API token must not contain control characters",
        ));
    }
    Ok(Zeroizing::new(token))
}

/// Serve authenticated loopback HTTP as an unprivileged IPC frontend.
/// Blocks until the server stops; the root executor is a separate process.
pub fn serve_http(listen: &str, token_file: &Path, config: Config) -> Result<(), ServctlError> {
    serve_http_with_executor(
        listen,
        token_file,
        config,
        Path::new(crate::executor::DEFAULT_EXECUTOR_SOCKET),
    )
}

/// Serve the unprivileged HTTP frontend using a specific root executor IPC
/// socket. The executor is a separate process and is never constructed here.
pub fn serve_http_with_executor(
    listen: &str,
    token_file: &Path,
    _config: Config,
    executor_socket: &Path,
) -> Result<(), ServctlError> {
    let address = validate_listen_addr(listen)?;
    // Fail fast on a missing or invalid token file at startup; the file is
    // re-read and re-validated per request afterwards (rotation support).
    let _ = read_token_file(token_file)?;
    let (sender, receiver) = executor_channel();
    let state = HttpState::new(sender, token_file);
    let app = router(state);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            ServctlError::internal(format!("unable to start the HTTP runtime: {error}"))
        })?;
    runtime.block_on(async {
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_ipc_executor_loop(
            executor_socket.to_path_buf(),
            receiver,
        ));
        local
            .run_until(async move {
                // Support systemd socket activation: if LISTEN_FDS is set,
                // use the passed socket instead of binding a new one.
                let listener = if let Ok(listen_fds) = std::env::var("LISTEN_FDS") {
                    if listen_fds == "1" {
                        crate::executor::require_socket_activation_pid()?;
                        use std::os::unix::io::FromRawFd;
                        // systemd passes the socket as fd 3
                        let fd = 3;
                        let std_listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
                        std_listener.set_nonblocking(true).map_err(|error| {
                            ServctlError::execution(format!(
                                "unable to set socket nonblocking: {error}"
                            ))
                        })?;
                        tokio::net::TcpListener::from_std(std_listener).map_err(|error| {
                            ServctlError::execution(format!(
                                "unable to create tokio listener from socket: {error}"
                            ))
                        })?
                    } else {
                        tokio::net::TcpListener::bind(address)
                            .await
                            .map_err(|error| {
                                ServctlError::execution(format!(
                                    "unable to bind HTTP API listener on {address}: {error}"
                                ))
                            })?
                    }
                } else {
                    tokio::net::TcpListener::bind(address)
                        .await
                        .map_err(|error| {
                            ServctlError::execution(format!(
                                "unable to bind HTTP API listener on {address}: {error}"
                            ))
                        })?
                };
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .map_err(|error| {
                    ServctlError::execution(format!("HTTP API server failed: {error}"))
                })
            })
            .await
    })
}

/// Validate a remote TLS bind address. Unlike the loopback-only HTTP
/// listener, remote TLS may bind to non-loopback addresses, but wildcard
/// addresses (`0.0.0.0`, `::`) are refused unless explicitly allowed by
/// the operator (ADR-0015).
pub fn validate_remote_listen_addr(
    listen: &str,
    allow_wildcard: bool,
) -> Result<SocketAddr, ServctlError> {
    let address: SocketAddr = listen
        .parse()
        .map_err(|error| ServctlError::invalid_input(format!("invalid listen address: {error}")))?;
    let is_wildcard = address.ip().is_unspecified();
    if is_wildcard && !allow_wildcard {
        return Err(ServctlError::invalid_input(
            "wildcard bind address refused by default; set remote_tls.allow_wildcard_bind = true for a documented override (ADR-0015)",
        ));
    }
    Ok(address)
}

/// Load the TLS server configuration from PEM files. TLS 1.3 is the
/// minimum protocol version (ADR-0015). When `client_ca_path` is provided,
/// mTLS client certificate verification is enabled; otherwise bearer
/// tokens are used as the fallback authentication over validated TLS.
#[allow(deprecated)]
fn load_tls_server_config(
    certificate_path: &Path,
    private_key_path: &Path,
    client_ca_path: Option<&Path>,
) -> Result<Arc<ServerConfig>, ServctlError> {
    // Install the ring CryptoProvider explicitly to avoid ambiguity
    // when multiple crypto providers are available.
    let _ = rustls::crypto::ring::default_provider().install_default();
    // Load the certificate chain.
    let cert_file = std::fs::File::open(certificate_path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!(
                "unable to open TLS certificate {}: {error}",
                certificate_path.display()
            ),
        )
    })?;
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut std::io::BufReader::new(cert_file))
            .collect::<Result<_, _>>()
            .map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    format!("unable to parse TLS certificate: {error}"),
                )
            })?;
    if certs.is_empty() {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            "TLS certificate file contains no certificates",
        ));
    }

    // Load the private key.
    let key_file = std::fs::File::open(private_key_path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!(
                "unable to open TLS private key {}: {error}",
                private_key_path.display()
            ),
        )
    })?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(key_file))
        .map_err(|error| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("unable to parse TLS private key: {error}"),
            )
        })?
        .ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "TLS private key file contains no key",
            )
        })?;

    // Build the server config with TLS 1.3 minimum.
    let builder = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]);

    // If a client CA is provided, enable mTLS client certificate
    // verification; otherwise use no client auth (bearer token fallback).
    let config = if let Some(ca_path) = client_ca_path {
        let ca_file = std::fs::File::open(ca_path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to open client CA {}: {error}", ca_path.display()),
            )
        })?;
        let ca_certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut std::io::BufReader::new(ca_file))
                .collect::<Result<_, _>>()
                .map_err(|error| {
                    ServctlError::new(
                        ErrorCode::StateCorrupt,
                        format!("unable to parse client CA: {error}"),
                    )
                })?;
        if ca_certs.is_empty() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "client CA file contains no certificates",
            ));
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in ca_certs {
            roots.add(cert).map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    format!("unable to add client CA certificate: {error}"),
                )
            })?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|error| {
                ServctlError::internal(format!("unable to build client verifier: {error}"))
            })?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };

    let config = config.with_single_cert(certs, key).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("unable to load TLS certificate and key: {error}"),
        )
    })?;
    Ok(Arc::new(config))
}

/// A TCP listener that yields TLS-wrapped streams for axum serving.
/// Wraps a `tokio::net::TcpListener` and a `TlsAcceptor`; each accepted
/// connection is wrapped with TLS before being yielded to axum.
struct TlsListener {
    listener: tokio::net::TcpListener,
    acceptor: TlsAcceptor,
}

impl TlsListener {
    fn new(listener: tokio::net::TcpListener, acceptor: TlsAcceptor) -> Self {
        Self { listener, acceptor }
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = match self.listener.accept().await {
                Ok(pair) => pair,
                Err(_) => continue,
            };
            match self.acceptor.accept(stream).await {
                Ok(tls_stream) => return (tls_stream, addr),
                Err(_) => continue,
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

/// Serve the HTTP API over TLS (ADR-0015 remote transport). Requires an
/// explicit `remote_tls` opt-in in the configuration with an
/// operator-supplied bind address and TLS certificate. TLS 1.3 is the
/// minimum protocol version. When `client_ca_path` is configured, mTLS
/// client certificates are required; otherwise bearer tokens are the
/// fallback over validated TLS.
pub fn serve_https(_listen: &str, token_file: &Path, config: Config) -> Result<(), ServctlError> {
    serve_https_with_executor(
        _listen,
        token_file,
        config,
        Path::new(crate::executor::DEFAULT_EXECUTOR_SOCKET),
    )
}

/// Optional TLS file overrides used by systemd credential delivery.
#[derive(Debug, Default, Clone)]
pub struct TlsOverride {
    pub certificate_path: Option<PathBuf>,
    pub private_key_path: Option<PathBuf>,
    pub client_ca_path: Option<PathBuf>,
}

/// Serve the unprivileged remote TLS frontend through the executor's
/// read-only IPC policy. Remote mutation permission is derived by the root
/// executor from the frontend UID, never from this process or the request.
pub fn serve_https_with_executor(
    listen: &str,
    token_file: &Path,
    config: Config,
    executor_socket: &Path,
) -> Result<(), ServctlError> {
    serve_https_with_executor_and_tls(
        listen,
        token_file,
        config,
        executor_socket,
        TlsOverride::default(),
    )
}

/// Variant of `serve_https_with_executor` with explicit certificate, key,
/// and optional client-CA paths. Packaged units use these for credentials;
/// manual invocations normally leave the override empty.
pub fn serve_https_with_executor_and_tls(
    _listen: &str,
    token_file: &Path,
    mut config: Config,
    executor_socket: &Path,
    tls: TlsOverride,
) -> Result<(), ServctlError> {
    if let Some(path) = tls.certificate_path {
        config.remote_tls.certificate_path =
            Some(path.into_os_string().into_string().map_err(|_| {
                ServctlError::invalid_input("TLS certificate path must be valid UTF-8")
            })?);
    }
    if let Some(path) = tls.private_key_path {
        config.remote_tls.private_key_path =
            Some(path.into_os_string().into_string().map_err(|_| {
                ServctlError::invalid_input("TLS private key path must be valid UTF-8")
            })?);
    }
    if let Some(path) = tls.client_ca_path {
        config.remote_tls.client_ca_path =
            Some(path.into_os_string().into_string().map_err(|_| {
                ServctlError::invalid_input("TLS client CA path must be valid UTF-8")
            })?);
    }
    let remote = &config.remote_tls;
    if !remote.enabled {
        return Err(ServctlError::unsupported(
            "remote TLS listener is disabled; set remote_tls.enabled = true to opt in (ADR-0015)",
        ));
    }
    let bind = remote.bind_address.as_deref().ok_or_else(|| {
        ServctlError::invalid_input("remote_tls.bind_address is required when enabled")
    })?;
    let address = validate_remote_listen_addr(bind, remote.allow_wildcard_bind)?;
    let cert_path = remote.certificate_path.as_deref().ok_or_else(|| {
        ServctlError::invalid_input("remote_tls.certificate_path is required when enabled")
    })?;
    let key_path = remote.private_key_path.as_deref().ok_or_else(|| {
        ServctlError::invalid_input("remote_tls.private_key_path is required when enabled")
    })?;
    let client_ca = remote.client_ca_path.as_deref().map(Path::new);
    let allow_remote_journal_reads = remote.allow_remote_journal_reads;

    let tls_config = load_tls_server_config(Path::new(cert_path), Path::new(key_path), client_ca)?;
    let acceptor = TlsAcceptor::from(tls_config);

    // Fail fast on a missing or invalid token file at startup.
    let _ = read_token_file(token_file)?;
    let (sender, receiver) = executor_channel();
    let state = HttpState::with_rate_limit_and_remote(
        sender,
        token_file,
        HTTP_DEFAULT_RATE_LIMIT_PER_MINUTE,
        true,
    )
    .with_remote_journal_policy(allow_remote_journal_reads);
    let app = router(state);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            ServctlError::internal(format!("unable to start the HTTPS runtime: {error}"))
        })?;
    runtime.block_on(async {
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_ipc_executor_loop(
            executor_socket.to_path_buf(),
            receiver,
        ));
        local
            .run_until(async move {
                let tcp_listener =
                    tokio::net::TcpListener::bind(address)
                        .await
                        .map_err(|error| {
                            ServctlError::execution(format!(
                                "unable to bind HTTPS API listener on {address}: {error}"
                            ))
                        })?;
                let tls_listener = TlsListener::new(tcp_listener, acceptor);
                axum::serve(tls_listener, app).await.map_err(|error| {
                    ServctlError::execution(format!("HTTPS API server failed: {error}"))
                })
            })
            .await
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    const TEST_TOKEN: &str = "test-token-0123456789abcdef0123456789";
    const ROTATED_TOKEN: &str = "rotated-token-0123456789abcdef0123456789ab";

    fn execute_request(token: Option<&str>, payload: &str) -> HttpRequest<Body> {
        let mut builder = HttpRequest::builder()
            .method("POST")
            .uri("/v1/execute")
            .header(axum::http::header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            builder = builder.header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Body::from(payload.to_string())).unwrap()
    }

    fn journal_request(token: &str) -> HttpRequest<Body> {
        HttpRequest::builder()
            .method("GET")
            .uri("/v1/operations")
            .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    }

    /// Build a request carrying a specific peer address, for per-client rate
    /// limit tests.
    fn execute_request_from(
        token: Option<&str>,
        payload: &str,
        peer: SocketAddr,
    ) -> HttpRequest<Body> {
        let mut request = execute_request(token, payload);
        request.extensions_mut().insert(ConnectInfo(peer));
        request
    }

    /// Write the test token to an owner-only file and build HTTP state for
    /// it. Returns the state and the token directory for cleanup.
    fn test_state(
        sender: tokio::sync::mpsc::Sender<HttpRequestMessage>,
        limit: u32,
    ) -> (HttpState, std::path::PathBuf) {
        let directory = std::env::temp_dir().join(format!(
            "servctl-api-http-test-{}",
            servctl_core::OperationId::new().as_str()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let token_path = directory.join("api.token");
        std::fs::write(&token_path, TEST_TOKEN).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        (
            HttpState::with_rate_limit(sender, &token_path, limit),
            directory,
        )
    }

    async fn body_json(response: Response) -> serde_json::Value {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn read_request() -> String {
        serde_json::json!({
            "schema_version": 1,
            "operation": "system.info",
            "parameters": {},
        })
        .to_string()
    }

    #[tokio::test]
    async fn queued_http_mutation_returns_202_and_cancellation_is_visible() {
        let root = std::env::temp_dir().join(format!(
            "servctl-api-http-queue-test-{}",
            servctl_core::OperationId::new().as_str()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let paths = servctl_core::FileStatePaths::for_testing(&root);
        let mut executor = Executor::new_for_testing(Config::default(), paths).unwrap();
        let install = serde_json::json!({
            "schema_version": 1,
            "operation": "packages.install",
            "parameters": {"package": "servctl-queue-test-nonexistent"},
            "confirmation": "destructive-yes",
        })
        .to_string();
        let (respond, response) = oneshot::channel();
        handle_executor_message(
            &mut executor,
            HttpRequestMessage {
                payload: install.into_bytes(),
                respond,
            },
            true,
        );
        let response = response.await.unwrap();
        assert_eq!(response.status, StatusCode::ACCEPTED);
        let envelope: serde_json::Value = serde_json::from_slice(&response.payload).unwrap();
        assert_eq!(envelope["success"], true, "{envelope}");
        let operation_id = envelope["operation_id"].as_str().unwrap().to_string();

        let cancel = serde_json::json!({
            "schema_version": 1,
            "operation": "operations.cancel",
            "parameters": {"operation_id": operation_id},
        })
        .to_string();
        let (respond, response) = oneshot::channel();
        handle_executor_message(
            &mut executor,
            HttpRequestMessage {
                payload: cancel.into_bytes(),
                respond,
            },
            true,
        );
        let response = response.await.unwrap();
        assert_eq!(response.status, StatusCode::OK);
        let envelope: serde_json::Value = serde_json::from_slice(&response.payload).unwrap();
        assert_eq!(envelope["success"], true, "{envelope}");
        assert_eq!(envelope["outcome"], "cancelled", "{envelope}");
        assert!(!executor.has_pending());

        drop(executor);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn http_requires_a_valid_bearer_token() {
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let (state, directory) = test_state(sender, 100);
        let app = router(state);
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_executor_loop(executor, receiver));
        local
            .run_until(async move {
                let response = app
                    .clone()
                    .oneshot(execute_request(None, &read_request()))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                let response = app
                    .oneshot(execute_request(Some("wrong-token"), &read_request()))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                let envelope = body_json(response).await;
                assert_eq!(envelope["error"]["code"], "authorization_denied");
            })
            .await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn remote_journal_reads_require_explicit_opt_in() {
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let (mut state, directory) = test_state(sender, 100);
        state.remote = true;
        let denied_app = router(state.clone().with_remote_journal_policy(false));
        let allowed_app = router(state.with_remote_journal_policy(true));
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_executor_loop_with_policy(executor, receiver, false));
        local
            .run_until(async move {
                let response = denied_app
                    .oneshot(journal_request(TEST_TOKEN))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::FORBIDDEN);

                let response = allowed_app
                    .oneshot(journal_request(TEST_TOKEN))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
            })
            .await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn remote_cancellation_is_refused_without_journal_read_classification() {
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let (mut state, directory) = test_state(sender, 100);
        state.remote = true;
        let app = router(state.with_remote_journal_policy(false));
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_executor_loop_with_policy(executor, receiver, false));
        local
            .run_until(async move {
                let response = app
                    .clone()
                    .oneshot(execute_request(Some(TEST_TOKEN), &read_request()))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(body_json(response).await["success"], true);

                let mutation = serde_json::json!({
                    "schema_version": 1,
                    "operation": "packages.install",
                    "parameters": {"package": "servctl-remote-mutation-test"},
                    "confirmation": "destructive-yes",
                })
                .to_string();
                let response = app
                    .clone()
                    .oneshot(execute_request(Some(TEST_TOKEN), &mutation))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    body_json(response).await["error"]["code"],
                    "unsupported_backend"
                );

                let request = HttpRequest::builder()
                    .method("POST")
                    .uri("/v1/operations/not-a-uuid/cancel")
                    .header(
                        axum::http::header::AUTHORIZATION,
                        format!("Bearer {TEST_TOKEN}"),
                    )
                    .body(Body::empty())
                    .unwrap();
                let response = app.oneshot(request).await.unwrap();
                // It is not misclassified as a journal read, and the
                // executor refuses the remote mutation before parsing or
                // accessing the operation record.
                assert_eq!(response.status(), StatusCode::OK);
                let envelope = body_json(response).await;
                assert_eq!(envelope["error"]["code"], "unsupported_backend");
            })
            .await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn http_executes_reads_and_refuses_mutations_and_forgeries() {
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let (state, directory) = test_state(sender, 100);
        let app = router(state);
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_executor_loop(executor, receiver));
        local
            .run_until(async move {
                let response = app
                    .clone()
                    .oneshot(execute_request(Some(TEST_TOKEN), &read_request()))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let envelope = body_json(response).await;
                assert_eq!(envelope["success"], true, "{envelope}");

                // Mutations require an explicit confirmation word; without
                // it they are refused before any native action (T1).
                let mutation = serde_json::json!({
                    "schema_version": 1,
                    "operation": "packages.install",
                    "parameters": {"package": "demo"},
                })
                .to_string();
                let response = app
                    .clone()
                    .oneshot(execute_request(Some(TEST_TOKEN), &mutation))
                    .await
                    .unwrap();
                let envelope = body_json(response).await;
                assert_eq!(envelope["success"], false);
                assert_eq!(envelope["error"]["code"], "authorization_denied");

                // A destructive plan rejects the ordinary confirmation word.
                let destructive = serde_json::json!({
                    "schema_version": 1,
                    "operation": "packages.install",
                    "parameters": {"package": "demo"},
                    "confirmation": "yes",
                })
                .to_string();
                let response = app
                    .clone()
                    .oneshot(execute_request(Some(TEST_TOKEN), &destructive))
                    .await
                    .unwrap();
                let envelope = body_json(response).await;
                assert_eq!(envelope["success"], false);
                assert_eq!(envelope["error"]["code"], "authorization_denied");

                // A standard plan rejects the destructive confirmation word.
                let standard = serde_json::json!({
                    "schema_version": 1,
                    "operation": "packages.refresh",
                    "parameters": {},
                    "confirmation": "destructive-yes",
                })
                .to_string();
                let response = app
                    .clone()
                    .oneshot(execute_request(Some(TEST_TOKEN), &standard))
                    .await
                    .unwrap();
                let envelope = body_json(response).await;
                assert_eq!(envelope["success"], false);
                assert_eq!(envelope["error"]["code"], "authorization_denied");

                // Forged plan fields never decode (T1/T2).
                let forged = serde_json::json!({
                    "schema_version": 1,
                    "operation": "system.info",
                    "parameters": {},
                    "plan": {"operation_id": "forged"},
                })
                .to_string();
                let response = app
                    .oneshot(execute_request(Some(TEST_TOKEN), &forged))
                    .await
                    .unwrap();
                let envelope = body_json(response).await;
                assert_eq!(envelope["success"], false);
                assert_eq!(envelope["error"]["code"], "invalid_input");
            })
            .await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn http_enforces_rate_limits_and_body_limits() {
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let (state, directory) = test_state(sender, 2);
        let app = router(state);
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_executor_loop(executor, receiver));
        local
            .run_until(async move {
                for _ in 0..2 {
                    let response = app
                        .clone()
                        .oneshot(execute_request(Some(TEST_TOKEN), &read_request()))
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                }
                let response = app
                    .clone()
                    .oneshot(execute_request(Some(TEST_TOKEN), &read_request()))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            })
            .await;

        // Oversized bodies are refused with 413 (T5/T6).
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let (state, directory_b) = test_state(sender, 100);
        let app = router(state);
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_executor_loop(executor, receiver));
        local
            .run_until(async move {
                let oversized = "x".repeat(HTTP_MAX_BODY_BYTES + 1);
                let response = app
                    .oneshot(execute_request(Some(TEST_TOKEN), &oversized))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
            })
            .await;
        let _ = std::fs::remove_dir_all(&directory);
        let _ = std::fs::remove_dir_all(&directory_b);
    }

    #[test]
    fn remote_origin_checks_reject_lookalike_and_mismatched_hosts() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::HOST,
            axum::http::HeaderValue::from_static("127.0.0.1:8443"),
        );
        for origin in [
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com",
            "https://evil.example",
        ] {
            headers.insert(
                axum::http::header::ORIGIN,
                axum::http::HeaderValue::from_str(origin).unwrap(),
            );
            assert!(!origin_allowed(&headers), "origin {origin} must be refused");
        }
        headers.insert(
            axum::http::header::ORIGIN,
            axum::http::HeaderValue::from_static("http://localhost:3000"),
        );
        assert!(origin_allowed(&headers));
        headers.insert(
            axum::http::header::HOST,
            axum::http::HeaderValue::from_static("evil.example"),
        );
        assert!(!origin_allowed(&headers));
        headers.insert(
            axum::http::header::HOST,
            axum::http::HeaderValue::from_static("localhost:3000"),
        );
        assert!(origin_allowed(&headers));
    }

    #[test]
    fn listen_addresses_are_loopback_only() {
        assert!(validate_listen_addr("127.0.0.1:8089").is_ok());
        assert!(validate_listen_addr("[::1]:8089").is_ok());
        assert!(validate_listen_addr("0.0.0.0:8089").is_err());
        assert!(validate_listen_addr("192.168.1.10:8089").is_err());
        assert!(validate_listen_addr("not-an-address").is_err());
    }

    #[test]
    fn token_files_require_owner_only_permissions_and_sufficient_length() {
        let directory = std::env::temp_dir().join(format!(
            "servctl-api-http-test-{}",
            servctl_core::OperationId::new().as_str()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let token_path = directory.join("api.token");
        std::fs::write(&token_path, TEST_TOKEN).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(read_token_file(&token_path).unwrap().as_str(), TEST_TOKEN);
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                read_token_file(&token_path).is_err(),
                "group/other-readable token files must be refused"
            );
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();

            // Symlinked token files are refused even with safe permissions.
            let link_path = directory.join("api-link.token");
            std::os::unix::fs::symlink(&token_path, &link_path).unwrap();
            assert!(
                read_token_file(&link_path).is_err(),
                "symlinked token files must be refused"
            );
        }
        std::fs::write(&token_path, "short").unwrap();
        assert!(read_token_file(&token_path).is_err());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn token_comparison_is_constant_time_and_exact() {
        assert!(constant_time_eq(TEST_TOKEN, TEST_TOKEN));
        assert!(!constant_time_eq(TEST_TOKEN, "other-token"));
        assert!(!constant_time_eq(TEST_TOKEN, "short"));
    }

    #[tokio::test]
    async fn http_rate_limit_applies_before_authentication() {
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let (state, directory) = test_state(sender, 2);
        let app = router(state);
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_executor_loop(executor, receiver));
        local
            .run_until(async move {
                // Unauthenticated requests count against the same per-client
                // bucket: the first two get 401, the third is throttled.
                for _ in 0..2 {
                    let response = app
                        .clone()
                        .oneshot(execute_request(None, &read_request()))
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                }
                let response = app
                    .oneshot(execute_request(None, &read_request()))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            })
            .await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn http_rate_limits_are_per_client() {
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let (state, directory) = test_state(sender, 1);
        let app = router(state);
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_executor_loop(executor, receiver));
        let client_a: SocketAddr = "10.0.0.1:40001".parse().unwrap();
        let client_b: SocketAddr = "10.0.0.2:40002".parse().unwrap();
        local
            .run_until(async move {
                // Client A exhausts its bucket.
                let response = app
                    .clone()
                    .oneshot(execute_request_from(
                        Some(TEST_TOKEN),
                        &read_request(),
                        client_a,
                    ))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let response = app
                    .clone()
                    .oneshot(execute_request_from(
                        Some(TEST_TOKEN),
                        &read_request(),
                        client_a,
                    ))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
                // Client B has an independent bucket.
                let response = app
                    .oneshot(execute_request_from(
                        Some(TEST_TOKEN),
                        &read_request(),
                        client_b,
                    ))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
            })
            .await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn http_token_rotation_applies_without_restart() {
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let (state, directory) = test_state(sender, 100);
        let token_path = directory.join("api.token");
        let app = router(state);
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_executor_loop(executor, receiver));
        local
            .run_until(async move {
                let response = app
                    .clone()
                    .oneshot(execute_request(Some(TEST_TOKEN), &read_request()))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);

                // Rotate the token file: the old token stops working and the
                // new one works immediately, with no restart. Writing to the
                // existing file preserves its owner-only permissions.
                std::fs::write(&token_path, ROTATED_TOKEN).unwrap();
                let response = app
                    .clone()
                    .oneshot(execute_request(Some(TEST_TOKEN), &read_request()))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                let response = app
                    .oneshot(execute_request(Some(ROTATED_TOKEN), &read_request()))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
            })
            .await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn oversized_responses_are_replaced_by_error_envelopes() {
        let payload = cap_response(vec![b'x'; MAX_RESPONSE_BYTES + 1]);
        let envelope: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(envelope["success"], false);
        let small = cap_response(b"{}".to_vec());
        assert_eq!(small, b"{}".to_vec());
    }
}
