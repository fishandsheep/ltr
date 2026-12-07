use std::{
    env, fs,
    process::Command,
    sync::{LazyLock, OnceLock},
    time::Duration,
};

use anyhow::{anyhow, Result};
use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
};
use ltr_cli::{
    server::Server,
    shared::CONTROL_PORT,
    transport,
    web::{
        router, run_managed, ServeConfig, SessionInfo, SessionMode, SystemTunnelRole,
        SystemTunnelSpec, TunnelConfig, WebLimits, WebState,
    },
};
use serde_json::{json, Value};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{oneshot, Mutex},
    task::JoinHandle,
    time,
};
use tower::ServiceExt;

static SERIAL_GUARD: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

struct ServerGuard {
    task: JoinHandle<Result<()>>,
    config_dir: std::path::PathBuf,
    old_config_dir: Option<std::ffi::OsString>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        self.task.abort();
        match self.old_config_dir.take() {
            Some(path) => env::set_var("XDG_CONFIG_HOME", path),
            None => env::remove_var("XDG_CONFIG_HOME"),
        }
        let _ = fs::remove_dir_all(&self.config_dir);
    }
}

async fn wait_for_control_port_closed() -> Result<()> {
    for _ in 0..100 {
        if TcpStream::connect(("localhost", CONTROL_PORT))
            .await
            .is_err()
        {
            return Ok(());
        }
        time::sleep(Duration::from_millis(10)).await;
    }
    Err(anyhow!("previous server did not release control port"))
}

async fn free_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

fn server_tls() -> transport::ServerTlsConfig {
    static TLS: OnceLock<transport::ServerTlsConfig> = OnceLock::new();
    TLS.get_or_init(|| {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let dir = std::env::temp_dir().join(format!("ltr-web-cert-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        fs::write(&cert_path, cert.cert.pem()).unwrap();
        fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
        let tls = transport::load_server_tls(&cert_path, &key_path, None).unwrap();
        let _ = fs::remove_dir_all(dir);
        tls
    })
    .clone()
}

async fn spawn_server(secret: Option<&str>) -> Result<ServerGuard> {
    wait_for_control_port_closed().await?;
    let config_dir = std::env::temp_dir().join(format!("ltr-web-config-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&config_dir)?;
    let old_config_dir = env::var_os("XDG_CONFIG_HOME");
    env::set_var("XDG_CONFIG_HOME", &config_dir);
    let mut server = Server::new(1024..=65535, secret);
    server.set_tls(server_tls());
    let task = tokio::spawn(server.listen());

    for _ in 0..250 {
        if task.is_finished() {
            return match task.await {
                Ok(Ok(())) => Err(anyhow!("server exited before listening")),
                Ok(Err(err)) => Err(err),
                Err(err) => Err(err.into()),
            };
        }

        match TcpStream::connect(("localhost", CONTROL_PORT)).await {
            Ok(_) => {
                return Ok(ServerGuard {
                    task,
                    config_dir,
                    old_config_dir,
                });
            }
            Err(_) => time::sleep(Duration::from_millis(10)).await,
        }
    }

    Err(anyhow!("server did not start listening on control port"))
}

async fn json_response(response: axum::response::Response) -> Value {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body should read");
    serde_json::from_slice(&bytes).expect("body should be JSON")
}

fn remote_session(mode: SessionMode) -> SessionInfo {
    SessionInfo {
        mode,
        warnings: vec!["warning".to_string()],
        loopback_only: true,
        web_remote_url: Some("https://localhost:7836".to_string()),
        ssh_remote_endpoint: if mode == SessionMode::Home {
            Some("localhost:2222".to_string())
        } else {
            None
        },
    }
}

fn tunnel_config(name: &str) -> TunnelConfig {
    TunnelConfig {
        name: name.to_string(),
        local_port: 3000,
        to: "localhost".to_string(),
        port: None,
        local_host: "127.0.0.1".to_string(),
        secret: None,
    }
}

async fn wait_for_condition(mut check: impl FnMut() -> bool) -> Result<()> {
    for _ in 0..250 {
        if check() {
            return Ok(());
        }
        time::sleep(Duration::from_millis(20)).await;
    }
    Err(anyhow!("condition not met before timeout"))
}

#[tokio::test]
async fn get_session_returns_remote_metadata() {
    let state = WebState::new(remote_session(SessionMode::RemoteWeb));
    let app = router(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("request should succeed");
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_response(response).await;
    assert_eq!(body["mode"], "RemoteWeb");
    assert_eq!(body["loopback_only"], true);
    assert_eq!(body["web_remote_url"], "https://localhost:7836");
}

#[tokio::test]
async fn remote_api_requires_bearer_token() {
    let state = WebState::with_web_token(
        remote_session(SessionMode::RemoteWeb),
        Some("web-secret".to_string()),
    );
    let app = router(state);

    let unauthorized = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("request should succeed");
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let wrong_token = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header("authorization", "Bearer wrong")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("request should succeed");
    assert_eq!(wrong_token.status(), StatusCode::UNAUTHORIZED);

    let authorized = app
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header("authorization", "Bearer web-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("request should succeed");
    assert_eq!(authorized.status(), StatusCode::OK);
}

#[tokio::test]
async fn local_api_rejects_non_loopback_host_and_origin() {
    let app = router(WebState::default());
    let request = |host: &str, origin: Option<&str>| {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/api/tunnels")
            .header("content-type", "application/json")
            .header("host", host);
        if let Some(origin) = origin {
            builder = builder.header("origin", origin);
        }
        let local_port = if host.starts_with("127.") {
            22
        } else if host.starts_with("localhost") {
            23
        } else {
            24
        };
        builder
            .body(Body::from(
                json!({
                    "name": "dev",
                    "local_port": local_port,
                    "to": "attacker.example",
                    "port": null,
                    "local_host": "127.0.0.1",
                    "secret": null
                })
                .to_string(),
            ))
            .unwrap()
    };

    let rebinding = app
        .clone()
        .oneshot(request("attacker.example:7836", None))
        .await
        .expect("request should succeed");
    assert_eq!(rebinding.status(), StatusCode::FORBIDDEN);

    let evil_origin_scheme = app
        .clone()
        .oneshot(request(
            "localhost:7836",
            Some("javascript://localhost:7836"),
        ))
        .await
        .expect("request should succeed");
    assert_eq!(evil_origin_scheme.status(), StatusCode::FORBIDDEN);

    let malformed_origin = app
        .clone()
        .oneshot(request("localhost:7836", Some("not-an-origin")))
        .await
        .expect("request should succeed");
    assert_eq!(malformed_origin.status(), StatusCode::FORBIDDEN);

    let cross_site = app
        .clone()
        .oneshot(request("localhost:7836", Some("https://attacker.example")))
        .await
        .expect("request should succeed");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    for host in ["127.0.0.1:7836", "localhost:7836", "[::1]:7836"] {
        let response = app
            .clone()
            .oneshot(request(host, Some("http://localhost:7836")))
            .await
            .expect("request should succeed");
        assert_eq!(response.status(), StatusCode::CREATED, "host {host}");
    }
}

#[tokio::test]
async fn index_and_assets_use_revalidation_caching() {
    let app = router(WebState::default());

    let response = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .expect("request should succeed");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap(),
        "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    );

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/js/app.mjs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("request should succeed");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-cache"
    );
    let etag = response
        .headers()
        .get(header::ETAG)
        .expect("asset should carry an ETag")
        .to_str()
        .expect("ETag should be ASCII")
        .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .uri("/js/app.mjs")
                .header(header::IF_NONE_MATCH, etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("request should succeed");
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn get_tunnels_returns_empty_array() {
    let app = router(WebState::default());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/tunnels")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("request should succeed");
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_response(response).await;
    assert_eq!(body, json!([]));
}

#[tokio::test]
async fn web_state_rejects_tunnels_over_configured_limit() -> Result<()> {
    let state = WebState::with_limits(
        SessionInfo::local(),
        None,
        None,
        WebLimits {
            max_tunnels: 1,
            max_active_connections: 1,
            max_log_lines: 2,
        },
    );
    state.create_tunnel(tunnel_config("one")).await?;
    let error = state
        .create_tunnel(TunnelConfig {
            name: "two".to_string(),
            local_port: 3001,
            ..tunnel_config("two")
        })
        .await
        .unwrap_err();
    assert!(error.message.contains("tunnel limit reached"));
    Ok(())
}

#[tokio::test]
async fn remote_mode_rejects_non_loopback_local_host() {
    let app = router(WebState::new(remote_session(SessionMode::RemoteWeb)));
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tunnels")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "name": "dev",
                        "local_port": 3000,
                        "to": "localhost",
                        "port": null,
                        "local_host": "192.168.1.10",
                        "secret": null
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .expect("request should succeed");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn locked_system_tunnel_actions_return_conflict() -> Result<()> {
    let state = WebState::new(remote_session(SessionMode::Home));
    let id = state
        .create_system_tunnel(SystemTunnelSpec {
            role: SystemTunnelRole::WebConsole,
            config: TunnelConfig {
                port: Some(7836),
                ..tunnel_config("Web Console")
            },
            display_url: Some("https://localhost:7836".to_string()),
        })
        .await?;
    let app = router(state);

    for (method, uri) in [
        ("PUT", format!("/api/tunnels/{id}")),
        ("DELETE", format!("/api/tunnels/{id}")),
        ("POST", format!("/api/tunnels/{id}/stop")),
    ] {
        let builder = Request::builder().method(method).uri(uri);
        let request = if method == "PUT" {
            builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&tunnel_config("other"))?))
                .unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        };
        let response = app.clone().oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    Ok(())
}

#[tokio::test]
async fn tunnel_crud_and_logs_api() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;
    let _server = spawn_server(None).await?;
    let app = router(WebState::default());

    let create_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tunnels")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&tunnel_config("dev"))?))
                .unwrap(),
        )
        .await?;
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let create_body = json_response(create_response).await;
    let id = create_body["id"]
        .as_str()
        .expect("id should exist")
        .to_string();

    let start_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/tunnels/{id}/start"))
                .body(Body::empty())
                .unwrap(),
        )
        .await?;
    assert_eq!(start_response.status(), StatusCode::OK);

    let mut list_body = json!([]);
    wait_for_condition(|| false).await.err();
    for _ in 0..250 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/tunnels")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await?;
        list_body = json_response(response).await;
        if list_body[0]["status"] == "Running" {
            break;
        }
        time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(list_body[0]["status"], "Running");
    assert_eq!(list_body[0]["kind"], "User");
    assert_eq!(list_body[0]["locked"], false);

    let logs_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/tunnels/{id}/logs"))
                .body(Body::empty())
                .unwrap(),
        )
        .await?;
    assert_eq!(logs_response.status(), StatusCode::OK);
    let logs_body = json_response(logs_response).await;
    assert!(logs_body["logs"].as_array().expect("logs array").len() >= 2);

    let stop_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/tunnels/{id}/stop"))
                .body(Body::empty())
                .unwrap(),
        )
        .await?;
    assert_eq!(stop_response.status(), StatusCode::OK);

    let delete_response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/tunnels/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await?;
    assert_eq!(delete_response.status(), StatusCode::OK);

    Ok(())
}

#[tokio::test]
async fn managed_remote_web_starts_and_stops_system_tunnel() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;
    let _server = spawn_server(None).await?;
    let web_port = free_port().await?;
    let state = WebState::new(remote_session(SessionMode::RemoteWeb));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(run_managed(
        ServeConfig {
            addr: "127.0.0.1:0".parse().unwrap(),
            session: state.session().await,
        },
        state.clone(),
        vec![SystemTunnelSpec {
            role: SystemTunnelRole::WebConsole,
            config: TunnelConfig {
                name: "Web Console".to_string(),
                local_port: 9,
                to: "localhost".to_string(),
                port: Some(web_port),
                local_host: "127.0.0.1".to_string(),
                secret: None,
            },
            display_url: Some(format!("https://localhost:{web_port}")),
        }],
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    for _ in 0..250 {
        let tunnels = state.list_tunnels().await;
        if tunnels.len() == 1 && tunnels[0].status == ltr_cli::web::TunnelStatus::Running {
            assert_eq!(tunnels[0].kind, ltr_cli::web::TunnelKind::System);
            assert!(tunnels[0].remote_port.is_some());
            break;
        }
        time::sleep(Duration::from_millis(20)).await;
    }

    let session = state.session().await;
    assert_eq!(
        session.web_remote_url.as_deref(),
        Some(format!("https://localhost:{web_port}").as_str())
    );

    let _ = shutdown_tx.send(());
    task.await??;

    let tunnels = state.list_tunnels().await;
    assert_eq!(tunnels[0].status, ltr_cli::web::TunnelStatus::Stopped);
    Ok(())
}

#[tokio::test]
async fn managed_remote_web_uses_fallback_web_port_for_system_tunnel() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;
    let _server = spawn_server(None).await?;
    let occupied = TcpListener::bind("127.0.0.1:0").await?;
    let occupied_addr = occupied.local_addr()?;
    let web_port = free_port().await?;
    let state = WebState::new(remote_session(SessionMode::RemoteWeb));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(run_managed(
        ServeConfig {
            addr: occupied_addr,
            session: state.session().await,
        },
        state.clone(),
        vec![SystemTunnelSpec {
            role: SystemTunnelRole::WebConsole,
            config: TunnelConfig {
                name: "Web Console".to_string(),
                local_port: occupied_addr.port(),
                to: "localhost".to_string(),
                port: Some(web_port),
                local_host: "127.0.0.1".to_string(),
                secret: None,
            },
            display_url: Some(format!("https://localhost:{web_port}")),
        }],
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    let mut saw_running = false;
    for _ in 0..250 {
        let tunnels = state.list_tunnels().await;
        if tunnels.len() == 1 && tunnels[0].status == ltr_cli::web::TunnelStatus::Running {
            assert_ne!(tunnels[0].config.local_port, occupied_addr.port());
            assert_ne!(tunnels[0].config.local_port, 0);
            saw_running = true;
            break;
        }
        time::sleep(Duration::from_millis(20)).await;
    }
    assert!(saw_running, "system tunnel should start on fallback port");

    let _ = shutdown_tx.send(());
    task.await??;
    Ok(())
}

#[tokio::test]
async fn managed_home_starts_two_locked_system_tunnels() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;
    let _server = spawn_server(None).await?;
    let web_port = free_port().await?;
    let ssh_port = free_port().await?;
    let state = WebState::new(remote_session(SessionMode::Home));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(run_managed(
        ServeConfig {
            addr: "127.0.0.1:0".parse().unwrap(),
            session: state.session().await,
        },
        state.clone(),
        vec![
            SystemTunnelSpec {
                role: SystemTunnelRole::WebConsole,
                config: TunnelConfig {
                    name: "Web Console".to_string(),
                    local_port: 9,
                    to: "localhost".to_string(),
                    port: Some(web_port),
                    local_host: "127.0.0.1".to_string(),
                    secret: None,
                },
                display_url: Some(format!("https://localhost:{web_port}")),
            },
            SystemTunnelSpec {
                role: SystemTunnelRole::Ssh,
                config: TunnelConfig {
                    name: "SSH".to_string(),
                    local_port: 9,
                    to: "localhost".to_string(),
                    port: Some(ssh_port),
                    local_host: "127.0.0.1".to_string(),
                    secret: None,
                },
                display_url: Some(format!("localhost:{ssh_port}")),
            },
        ],
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    for _ in 0..250 {
        let tunnels = state.list_tunnels().await;
        if tunnels.len() == 2
            && tunnels
                .iter()
                .all(|tunnel| tunnel.status == ltr_cli::web::TunnelStatus::Running)
        {
            assert!(tunnels.iter().all(|tunnel| tunnel.locked));
            break;
        }
        time::sleep(Duration::from_millis(20)).await;
    }

    let session = state.session().await;
    assert_eq!(
        session.web_remote_url.as_deref(),
        Some(format!("https://localhost:{web_port}").as_str())
    );
    assert_eq!(
        session.ssh_remote_endpoint.as_deref(),
        Some(format!("localhost:{ssh_port}").as_str())
    );

    let _ = shutdown_tx.send(());
    task.await??;
    Ok(())
}

#[tokio::test]
async fn managed_web_adopts_identical_user_tunnel() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;
    let _server = spawn_server(None).await?;
    let web_port = free_port().await?;
    let console_port = free_port().await?;
    let state = WebState::new(remote_session(SessionMode::RemoteWeb));

    // A user tunnel with the same identity as the system web-console tunnel
    // (same local console port, target, and remote port), persisted earlier
    // through the console — the "identical tunnel exists" rerun scenario.
    let user_id = state
        .create_tunnel(TunnelConfig {
            name: "my console".to_string(),
            local_port: console_port,
            to: "localhost".to_string(),
            port: Some(web_port),
            local_host: "127.0.0.1".to_string(),
            secret: None,
        })
        .await
        .expect("user tunnel should be created");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let managed_state = state.clone();
    let task = tokio::spawn(run_managed(
        ServeConfig {
            addr: format!("127.0.0.1:{console_port}").parse().unwrap(),
            session: state.session().await,
        },
        state,
        vec![SystemTunnelSpec {
            role: SystemTunnelRole::WebConsole,
            config: TunnelConfig {
                name: "Web Console".to_string(),
                local_port: console_port,
                to: "localhost".to_string(),
                port: Some(web_port),
                local_host: "127.0.0.1".to_string(),
                secret: None,
            },
            display_url: Some(format!("https://localhost:{web_port}")),
        }],
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    // The system tunnel adopts the existing identity instead of failing.
    // Poll with real yields so the managed task gets scheduled (a bare
    // wait_for_running would fail before the task ever runs).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let info = managed_state.get_tunnel(&user_id).await?;
        match (info.status, std::time::Instant::now() < deadline) {
            (ltr_cli::web::TunnelStatus::Running, _) => break,
            (ltr_cli::web::TunnelStatus::Failed, _) => {
                panic!("adopted tunnel failed: {:?}", info.error)
            }
            (_, true) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            (_, false) => panic!("adopted tunnel never started: {info:?}"),
        }
    }
    let listing = managed_state.list_tunnels().await;
    assert_eq!(
        listing.len(),
        1,
        "adoption must not create a second entry: {listing:?}"
    );
    assert_eq!(
        listing[0].id, user_id,
        "adopted tunnel should remain the same entry"
    );
    assert!(listing[0].locked, "adopted tunnel should be system-managed");

    shutdown_tx.send(()).unwrap();
    task.await??;
    Ok(())
}

/// Serves one plaintext HTTP response per connection, standing in for a web
/// service behind a tunnel.
async fn spawn_http_service() -> Result<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            });
        }
    });
    Ok(port)
}

#[tokio::test]
async fn user_tunnel_protocol_is_detected_when_it_starts() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;
    let _server = spawn_server(None).await?;
    let service_port = spawn_http_service().await?;
    let app = router(WebState::new(remote_session(SessionMode::RemoteWeb)));

    let create_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tunnels")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&TunnelConfig {
                    local_port: service_port,
                    ..tunnel_config("site")
                })?))
                .unwrap(),
        )
        .await?;
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let id = json_response(create_response).await["id"]
        .as_str()
        .expect("id should exist")
        .to_string();

    let start_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/tunnels/{id}/start"))
                .body(Body::empty())
                .unwrap(),
        )
        .await?;
    assert_eq!(start_response.status(), StatusCode::OK);

    // Nobody asks for a detection: the console identifies the service by
    // itself once the tunnel is up, which is what makes its links usable.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut tunnel = json!(null);
    loop {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/tunnels")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await?;
        let tunnels = json_response(response).await;
        tunnel = tunnels
            .as_array()
            .and_then(|tunnels| tunnels.iter().find(|item| item["id"] == id.as_str()))
            .cloned()
            .unwrap_or(json!(null));
        if tunnel["status"] == "Running" && !tunnel["service_proto"].is_null() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "protocol was not detected: {tunnel}"
        );
        time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(tunnel["service_proto"], "http");
    assert!(tunnel["remote_port"].as_u64().is_some());
    Ok(())
}

/// Restores the data directory and reaps the owner processes when the test
/// ends, however it ends.
#[cfg(unix)]
struct InstanceFixture {
    old_data_dir: Option<std::ffi::OsString>,
    old_home: Option<std::ffi::OsString>,
    root: std::path::PathBuf,
    owners: Vec<std::process::Child>,
}

#[cfg(unix)]
impl InstanceFixture {
    fn new() -> Result<Self> {
        let root = std::env::temp_dir().join(format!("ltr-web-instances-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root)?;
        let old_data_dir = env::var_os("XDG_DATA_HOME");
        let old_home = env::var_os("HOME");
        // Linux reads the data directory from XDG_DATA_HOME, macOS from HOME.
        env::set_var("XDG_DATA_HOME", root.join("data"));
        env::set_var("HOME", &root);
        Ok(Self {
            old_data_dir,
            old_home,
            root,
            owners: Vec::new(),
        })
    }

    /// Starts a process that only sits there, so a record can name a pid that
    /// is really alive without being this test.
    fn spawn_owner(&mut self) -> Result<u32> {
        let owner = Command::new("sleep").arg("60").spawn()?;
        let pid = owner.id();
        self.owners.push(owner);
        Ok(pid)
    }
}

#[cfg(unix)]
impl Drop for InstanceFixture {
    fn drop(&mut self) {
        for owner in &mut self.owners {
            let _ = owner.kill();
            let _ = owner.wait();
        }
        match self.old_data_dir.take() {
            Some(path) => env::set_var("XDG_DATA_HOME", path),
            None => env::remove_var("XDG_DATA_HOME"),
        }
        match self.old_home.take() {
            Some(path) => env::set_var("HOME", path),
            None => env::remove_var("HOME"),
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn instances_api_lists_tunnels_of_other_processes() -> Result<()> {
    use ltr_cli::instances::Record;

    let _guard = SERIAL_GUARD.lock().await;
    let mut fixture = InstanceFixture::new()?;
    let record = |pid: u32, kind: &str, local: String, remote: String, started_at: u64| Record {
        pid,
        process_start: None,
        kind: kind.to_string(),
        local,
        remote: Some(remote),
        to: Some("relay.example".to_string()),
        started_at,
    };

    // `ltr ssh` run from a terminal, and a plain tunnel in front of a web service.
    let service_port = spawn_http_service().await?;
    let ssh_pid = fixture.spawn_owner()?;
    let tunnel_pid = fixture.spawn_owner()?;
    record(
        ssh_pid,
        "ssh",
        "127.0.0.1:22".to_string(),
        "relay.example:2222".to_string(),
        1_700_000_000,
    )
    .write()?;
    record(
        tunnel_pid,
        "tunnel",
        format!("127.0.0.1:{service_port}"),
        "relay.example:40000".to_string(),
        1_700_000_001,
    )
    .write()?;
    // A console from another process and this process's own console tunnel
    // are not relay tunnels.
    let console_pid = fixture.spawn_owner()?;
    record(
        console_pid,
        "console",
        "127.0.0.1:7836".to_string(),
        "relay.example:7836".to_string(),
        1_700_000_002,
    )
    .write()?;
    Record::new(
        "web",
        "127.0.0.1:7836".to_string(),
        Some("relay.example:7836".to_string()),
        Some("relay.example".to_string()),
    )
    .write()?;

    let app = router(WebState::new(remote_session(SessionMode::RemoteWeb)));
    let list = || {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    Request::builder()
                        .uri("/api/instances")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .expect("request should succeed");
            assert_eq!(response.status(), StatusCode::OK);
            json_response(response).await
        }
    };

    // The plain tunnel is fingerprinted in the background, so its protocol
    // shows up on a later poll.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut body = list().await;
    while body
        .as_array()
        .is_some_and(|instances| instances.iter().any(|item| item["service_proto"].is_null()))
    {
        assert!(
            std::time::Instant::now() < deadline,
            "protocol was not detected: {body}"
        );
        time::sleep(Duration::from_millis(20)).await;
        body = list().await;
    }

    let instances = body.as_array().expect("instances array");
    assert_eq!(instances.len(), 2, "{body}");
    let by_name = |name: &str| {
        instances
            .iter()
            .find(|item| item["config"]["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name} should be listed: {body}"))
    };
    let ssh = by_name("ssh");
    assert_eq!(ssh["kind"], "External");
    assert_eq!(ssh["pid"], ssh_pid);
    assert_eq!(ssh["status"], "Running");
    assert_eq!(ssh["locked"], true);
    assert_eq!(ssh["remote_port"], 2222);
    assert_eq!(ssh["config"]["local_host"], "127.0.0.1");
    assert_eq!(ssh["config"]["local_port"], 22);
    assert_eq!(ssh["config"]["to"], "relay.example");
    // Never linkable: the console knows what `ltr ssh` forwards.
    assert_eq!(ssh["service_proto"], "ssh");
    assert_eq!(ssh["created_at"], "2023-11-14T22:13:20Z");
    assert_eq!(ssh["has_secret"], false);

    let tunnel = by_name("tunnel");
    assert_eq!(tunnel["pid"], tunnel_pid);
    assert_eq!(tunnel["remote_port"], 40000);
    assert_eq!(tunnel["service_proto"], "http");
    assert_eq!(tunnel["created_at"], "2023-11-14T22:13:21Z");

    // Instances cannot be driven from here: they belong to their own process.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/tunnels/instance-{ssh_pid}/stop"))
                .body(Body::empty())
                .unwrap(),
        )
        .await?;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    Ok(())
}
