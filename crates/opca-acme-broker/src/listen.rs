//! Serving through wslib-http-server, logging what it only returns.

use axum::Router;
use wslib_error::Chain;
use wslib_http_server::{Listener, ServeError, Served, Tls, serve_http, serve_https};

pub(crate) async fn http(
    name: &'static str,
    listener: Listener,
    router: Router,
    stop: impl Future<Output = ()>,
) -> Result<(), ServeError> {
    let served = serve_http(watched(name, listener), router, stop).await?;
    log_cut_off(name, served);
    Ok(())
}

pub(crate) async fn https(
    name: &'static str,
    listener: Listener,
    router: Router,
    tls: Tls,
    stop: impl Future<Output = ()>,
) -> Result<(), ServeError> {
    let served = serve_https(watched(name, listener), router, tls, stop).await?;
    log_cut_off(name, served);
    Ok(())
}

fn watched(name: &'static str, listener: Listener) -> Listener {
    tracing::info!(listener = name, address = %listener.local_addr(), "listening");
    listener.on_accept_error(move |error| {
        tracing::warn!(listener = name, "{}", Chain::new(&error));
    })
}

fn log_cut_off(name: &'static str, served: Served) {
    if served.open_at_grace > 0 {
        tracing::warn!(
            listener = name,
            connections = served.open_at_grace,
            "closed connections still open at the end of the grace period"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::Notify;
    use wslib_http_server::Bounds;
    use wslib_telemetry::Logs;

    use super::*;

    #[tokio::test]
    async fn a_request_cut_off_at_the_stop_is_logged() {
        let logs = Logs::new(&["opca_acme_broker"]);
        let _logging = tracing::subscriber::set_default(logs.subscriber());
        let bounds = Bounds {
            grace: Duration::from_millis(50),
            ..Bounds::SERVING
        };
        let listener = Listener::bind((Ipv4Addr::LOCALHOST, 0).into(), bounds)
            .await
            .unwrap();
        let address = listener.local_addr();
        let reached = Arc::new(Notify::new());
        let router = Router::new().fallback({
            let reached = reached.clone();
            move || {
                reached.notify_one();
                std::future::pending::<()>()
            }
        });
        let client = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
            stream.write_all(request).await.unwrap();
            let _ = stream.read_to_end(&mut Vec::new()).await;
        };
        let (served, ()) = tokio::join!(http("API", listener, router, reached.notified()), client);
        served.unwrap();

        let records = logs.snapshot().records;
        assert!(
            records.iter().any(|r| r.message.contains("still open")),
            "{records:?}"
        );
    }
}
