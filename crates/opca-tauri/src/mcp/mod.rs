mod tools;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use log::{info, warn};
use opca_core::utils::files::{Readers, write_bytes};
use tauri::AppHandle;
use wslib_error::Chain;
use wslib_mcp::CancellationToken;
use wslib_mcp::http::{self, BearerAuth, ConnectionObserver, HttpConfig, Refusal};
use wslib_mcp::server::ToolServer;
use wslib_mcp::tauri_bridge::TauriBridge;
use wslib_secret::{Encoding, Secret};

use tools::OpcaTools;

const DEFAULT_PORT: u16 = 8790;

struct RefusalLog;

impl ConnectionObserver for RefusalLog {
    fn connected(&self, _session_id: &str) {}

    fn disconnected(&self, _session_id: &str) {}

    fn refused(&self, peer: SocketAddr, reason: Refusal) {
        warn!("[mcp] refused a request from {peer}: {reason:?}");
    }
}

pub fn start(app: AppHandle) {
    if let Err(e) = try_start(app) {
        warn!("[mcp] not started: {e}");
    }
}

fn try_start(app: AppHandle) -> Result<(), String> {
    let port = std::env::var("OPCA_MCP_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let token = match std::env::var("OPCA_MCP_TOKEN") {
        Ok(token) => token,
        Err(_) => Secret::random::<32>(Encoding::Base64Url)
            .map_err(|e| e.to_string())?
            .expose()
            .to_string(),
    };
    let listener = http::bind_with_retry(
        SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(2),
    )
    .map_err(|e| Chain::new(&e).to_string())?;

    let url = format!("http://127.0.0.1:{port}/mcp");
    // Outside app data: reading another app's container from a terminal trips macOS's privacy prompt.
    let handoff = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/mcp.json");
    let contents = serde_json::json!({ "url": url, "token": token }).to_string();
    write_bytes(&handoff, contents.as_bytes(), true, true, Readers::Private)
        .map_err(|e| e.to_string())?;

    let page = TauriBridge::new(&app);
    let router = Arc::new(OpcaTools::router());
    let identity = OpcaTools::identity();
    let config = HttpConfig {
        auth: BearerAuth::Token(token),
        allowed_origins: http::loopback_origins(port),
        observer: Some(Arc::new(RefusalLog)),
        ..HttpConfig::default()
    };
    let factory = move || {
        ToolServer::new(
            OpcaTools {
                app: app.clone(),
                page: page.clone(),
            },
            router.clone(),
            identity.clone(),
        )
    };
    tauri::async_runtime::spawn(async move {
        if let Err(e) = http::serve(listener, factory, config, CancellationToken::new()).await {
            warn!("[mcp] server stopped: {}", Chain::new(&e));
        }
    });
    info!("[mcp] dev server on {url}; token in {}", handoff.display());
    Ok(())
}
