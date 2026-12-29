//! M6 increment 2: authenticated loopback HTTP transport (ADR-0014).
//!
//! Axum-based HTTP on a loopback address only (T9). Clients authenticate with
//! a bearer token read from a root-only token file; every request is then
//! re-authorized executor-side exactly like the Unix-socket transport.
//!
//! The server runs on a single-threaded tokio runtime: HTTP tasks and the
//! synchronous executor share one thread through a channel, so the backend
//! command runner (which is intentionally not Send/Sync because of fixture
//! runners) never crosses threads. Execution stays sequential, which is the
//! concurrency bound for this increment.
//!
//! Hardening: constant-time token comparison, token-file permission and
//! length checks (T7), global fixed-window rate limiting and a
//! pending-request bound (T6), a 64 KiB body limit (T5/T6), and no tokens or
//! request bodies in logs (T7). The exposed operation set is unchanged from
//! the socket increment: reads and journal status only; every mutation is
//! refused (T10).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Router, middleware};
use servctl_core::{Config, Envelope, ErrorCode, ServctlError};
use tokio::sync::{Semaphore, oneshot};

use crate::{ApiRequest, Executor};

pub const HTTP_MAX_BODY_BYTES: usize = 64 * 1024;
pub const HTTP_DEFAULT_RATE_LIMIT_PER_MINUTE: u32 = 60;
pub const HTTP_RATE_WINDOW: Duration = Duration::from_secs(60);
pub const HTTP_MAX_PENDING_REQUESTS: usize = 8;
pub const MIN_TOKEN_LENGTH: usize = 32;

/// One request forwarded to the executor task.
pub struct HttpRequestMessage {
    pub payload: Vec<u8>,
    pub respond: oneshot::Sender<Vec<u8>>,
}

pub fn executor_channel() -> (
    tokio::sync::mpsc::Sender<HttpRequestMessage>,
    tokio::sync::mpsc::Receiver<HttpRequestMessage>,
) {
    tokio::sync::mpsc::channel(HTTP_MAX_PENDING_REQUESTS)
}

/// Execute forwarded requests sequentially on the current thread. Runs until
/// every HTTP sender is dropped.
pub async fn run_executor_loop(
    mut executor: Executor,
    mut receiver: tokio::sync::mpsc::Receiver<HttpRequestMessage>,
) {
    while let Some(message) = receiver.recv().await {
        // Token-authenticated HTTP peers map to the operator principal
        // (uid 0) with read capabilities only; mutations stay refused.
        let envelope = match serde_json::from_slice::<ApiRequest>(&message.payload) {
            Ok(request) => executor.execute_request(0, &request, true),
            Err(error) => Envelope::<serde_json::Value>::err(ServctlError::invalid_input(format!(
                "malformed API request: {error}"
            ))),
        };
        let payload = match serde_json::to_vec(&envelope) {
            Ok(payload) => payload,
            Err(error) => {
                let envelope = Envelope::<serde_json::Value>::err(ServctlError::internal(format!(
                    "unable to serialize API response: {error}"
                )));
                serde_json::to_vec(&envelope).unwrap_or_default()
            }
        };
        let _ = message.respond.send(payload);
    }
}

#[derive(Clone)]
pub struct HttpState {
    pub executor: tokio::sync::mpsc::Sender<HttpRequestMessage>,
    pub token: Arc<String>,
    pub rate_limit_per_minute: u32,
    bucket: Arc<Mutex<(Instant, u32)>>,
    pending: Arc<Semaphore>,
}

impl HttpState {
    pub fn new(executor: tokio::sync::mpsc::Sender<HttpRequestMessage>, token: String) -> Self {
        Self::with_rate_limit(executor, token, HTTP_DEFAULT_RATE_LIMIT_PER_MINUTE)
    }

    pub fn with_rate_limit(
        executor: tokio::sync::mpsc::Sender<HttpRequestMessage>,
        token: String,
        rate_limit_per_minute: u32,
    ) -> Self {
        Self {
            executor,
            token: Arc::new(token),
            rate_limit_per_minute,
            bucket: Arc::new(Mutex::new((Instant::now(), 0))),
            pending: Arc::new(Semaphore::new(HTTP_MAX_PENDING_REQUESTS)),
        }
    }

    fn check_rate_limit(&self) -> bool {
        let mut bucket = self
            .bucket
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if bucket.0.elapsed() >= HTTP_RATE_WINDOW {
            *bucket = (Instant::now(), 0);
        }
        bucket.1 += 1;
        bucket.1 <= self.rate_limit_per_minute
    }
}

/// Constant-time string comparison for bearer tokens (T7).
pub fn constant_time_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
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

async fn auth_middleware(
    State(state): State<HttpState>,
    request: Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    let Some(token) = bearer_token(request.headers()) else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            ServctlError::new(ErrorCode::AuthorizationDenied, "missing bearer token"),
        );
    };
    if !constant_time_eq(token, state.token.as_str()) {
        return error_response(
            StatusCode::UNAUTHORIZED,
            ServctlError::new(ErrorCode::AuthorizationDenied, "invalid bearer token"),
        );
    }
    next.run(request).await
}

/// Forward one raw JSON request to the executor task and await the
/// serialized envelope. Transport-level failures never reach the executor.
async fn forward(state: &HttpState, payload: Vec<u8>) -> Result<Vec<u8>, Response> {
    if payload.len() > HTTP_MAX_BODY_BYTES {
        return Err(error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            ServctlError::invalid_input("request body exceeds the size limit"),
        ));
    }
    if !state.check_rate_limit() {
        return Err(error_response(
            StatusCode::TOO_MANY_REQUESTS,
            ServctlError::new(
                ErrorCode::PartialOrUncertain,
                "API rate limit exceeded; retry after the rate window",
            ),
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
    receiver.await.map_err(|_| {
        error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ServctlError::new(
                ErrorCode::StateUnavailable,
                "API executor dropped the request",
            ),
        )
    })
}

fn json_response(payload: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        )],
        payload,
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
    Router::new()
        .route("/v1/execute", post(execute_handler))
        .route("/v1/operations", get(operations_list_handler))
        .route("/v1/operations/{id}", get(operations_show_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state)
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

/// Read and validate the bearer token file. The file must be a regular file
/// not accessible by group or others and hold a token of at least 32
/// characters without control characters (T7).
pub fn read_token_file(path: &Path) -> Result<String, ServctlError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!("unable to read API token file {}: {error}", path.display()),
        )
    })?;
    if !metadata.is_file() {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            "API token path must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "API token file must not be accessible by group or others (mode 0600 required)",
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
    Ok(token)
}

/// Serve authenticated loopback HTTP on a single-threaded runtime. The
/// executor task and HTTP server share the thread through a channel, so no
/// backend state crosses threads. Blocks until the server stops.
pub fn serve_http(listen: &str, token_file: &Path, config: Config) -> Result<(), ServctlError> {
    let address = validate_listen_addr(listen)?;
    let token = read_token_file(token_file)?;
    let executor = Executor::new(config)?;
    let (sender, receiver) = executor_channel();
    let state = HttpState::new(sender, token);
    let app = router(state);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            ServctlError::internal(format!("unable to start the HTTP runtime: {error}"))
        })?;
    runtime.block_on(async {
        let local = tokio::task::LocalSet::new();
        local.spawn_local(run_executor_loop(executor, receiver));
        local
            .run_until(async move {
                let listener = tokio::net::TcpListener::bind(address)
                    .await
                    .map_err(|error| {
                        ServctlError::execution(format!(
                            "unable to bind HTTP API listener on {address}: {error}"
                        ))
                    })?;
                axum::serve(listener, app).await.map_err(|error| {
                    ServctlError::execution(format!("HTTP API server failed: {error}"))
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
    async fn http_requires_a_valid_bearer_token() {
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let app = router(HttpState::with_rate_limit(
            sender,
            TEST_TOKEN.to_string(),
            100,
        ));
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
    }

    #[tokio::test]
    async fn http_executes_reads_and_refuses_mutations_and_forgeries() {
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let app = router(HttpState::with_rate_limit(
            sender,
            TEST_TOKEN.to_string(),
            100,
        ));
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
    }

    #[tokio::test]
    async fn http_enforces_rate_limits_and_body_limits() {
        let executor = Executor::new(Config::default()).unwrap();
        let (sender, receiver) = executor_channel();
        let app = router(HttpState::with_rate_limit(
            sender,
            TEST_TOKEN.to_string(),
            2,
        ));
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
        let app = router(HttpState::with_rate_limit(
            sender,
            TEST_TOKEN.to_string(),
            100,
        ));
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
            assert_eq!(read_token_file(&token_path).unwrap(), TEST_TOKEN);
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                read_token_file(&token_path).is_err(),
                "group/other-readable token files must be refused"
            );
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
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
}
