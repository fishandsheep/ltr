//! Relay behaviour end to end: a relay, real clients, and visitors.
//!
//! Addresses are IPv4 literals throughout. `localhost` also resolves to
//! `::1`, the relay listens on IPv4 only, and Windows needs about two seconds
//! to refuse a loopback connection, so a name would make every client pay
//! that delay on each control connection and each forwarded connection.

use std::net::SocketAddr;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{anyhow, Result};
use ltr_cli::{
    client::Client,
    server::Server,
    shared::{ClientMessage, Delimited, ServerMessage, CONTROL_PORT},
};
use rstest::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio::time;

/// Guard to make sure that tests are run serially, not concurrently.
static SERIAL_GUARD: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

struct ServerGuard {
    task: JoinHandle<Result<()>>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn wait_for_control_port_closed() -> Result<()> {
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", CONTROL_PORT))
            .await
            .is_err()
        {
            return Ok(());
        }
        time::sleep(Duration::from_millis(10)).await;
    }

    Err(anyhow!("previous server did not release control port"))
}

/// Spawn the server and wait until the control port is accepting connections.
async fn spawn_server(secret: Option<&str>) -> Result<ServerGuard> {
    wait_for_control_port_closed().await?;

    let task = tokio::spawn(Server::new(1024..=65535, secret).listen());

    for _ in 0..50 {
        if task.is_finished() {
            return match task.await {
                Ok(Ok(())) => Err(anyhow!("server exited before listening")),
                Ok(Err(err)) => Err(err),
                Err(err) => Err(err.into()),
            };
        }

        match TcpStream::connect(("127.0.0.1", CONTROL_PORT)).await {
            Ok(_) => return Ok(ServerGuard { task }),
            Err(_) => time::sleep(Duration::from_millis(10)).await,
        }
    }

    Err(anyhow!("server did not start listening on control port"))
}

/// Spawns a client with randomly assigned ports, returning the listener and remote address.
async fn spawn_client(secret: Option<&str>) -> Result<(TcpListener, SocketAddr)> {
    spawn_client_requesting(0, secret).await
}

/// Spawns a client asking the relay for `port`, returning the listener and
/// the remote address actually assigned.
async fn spawn_client_requesting(
    port: u16,
    secret: Option<&str>,
) -> Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = Client::new(
        "127.0.0.1",
        listener.local_addr()?.port(),
        "127.0.0.1",
        port,
        secret,
    )
    .await?;
    let remote_addr = ([127, 0, 0, 1], client.remote_port()).into();
    tokio::spawn(client.listen());
    Ok((listener, remote_addr))
}

/// Claims `port` on the relay and then goes silent: the control connection
/// stays open but nothing is ever read or answered, the way a client whose
/// machine went away without closing it looks from the relay.
async fn spawn_silent_holder(port: u16) -> Result<TcpStream> {
    let stream = TcpStream::connect(("127.0.0.1", CONTROL_PORT)).await?;
    let mut framed = Delimited::new(stream);
    framed.send(ClientMessage::Hello(port)).await?;
    match framed.recv_timeout().await? {
        Some(ServerMessage::Hello(assigned)) => assert_eq!(assigned, port),
        other => return Err(anyhow!("unexpected relay reply: {other:?}")),
    }
    Ok(framed.into_parts().io)
}

/// Reads until the peer closes the connection, failing on a timeout.
async fn wait_for_eof(stream: &mut TcpStream) -> Result<()> {
    let mut buf = [0u8; 64];
    loop {
        match time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(_)) => {}
            other => return Err(anyhow!("connection was not closed: {other:?}")),
        }
    }
}

/// Accepts connections and drops them, standing in for a service that has
/// nothing to say.
async fn drain_connections(listener: TcpListener) {
    while let Ok((stream, _)) = listener.accept().await {
        drop(stream);
    }
}

async fn roundtrip(addr: SocketAddr, payload: &'static [u8]) -> Result<()> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(payload).await?;

    let mut buf = vec![0; payload.len()];
    stream.read_exact(&mut buf).await?;
    assert_eq!(buf, payload);
    Ok(())
}

/// Connects to the tunnel repeatedly until a payload comes back. The tunnel
/// may still be reconnecting, and a slow runner may need more than one
/// attempt, so each try gets a generous budget and the service behind the
/// tunnel must keep accepting (see [`echo_connections`]).
async fn wait_for_roundtrip(addr: SocketAddr, payload: &'static [u8]) -> Result<()> {
    for _ in 0..80 {
        match time::timeout(Duration::from_secs(1), roundtrip(addr, payload)).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(_)) | Err(_) => time::sleep(Duration::from_millis(50)).await,
        }
    }

    Err(anyhow!("proxy did not recover before timeout"))
}

/// Echoes whatever each connection sends, for as many connections as arrive.
async fn echo_connections(listener: TcpListener) {
    while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await?;
            stream.write_all(&buf[..n]).await?;
            anyhow::Ok(())
        });
    }
}

async fn run_echo_service(listener: TcpListener, expected_connections: usize) -> Result<()> {
    for _ in 0..expected_connections {
        let (mut stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await?;
            stream.write_all(&buf[..n]).await?;
            anyhow::Ok(())
        });
    }

    Ok(())
}

#[rstest]
#[tokio::test]
async fn basic_proxy(#[values(None, Some(""), Some("abc"))] secret: Option<&str>) -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;

    let _server = spawn_server(secret).await?;
    let (listener, addr) = spawn_client(secret).await?;

    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut buf = [0u8; 11];
        stream.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"hello world");

        stream.write_all(b"I can send a message too!").await?;
        anyhow::Ok(())
    });

    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(b"hello world").await?;

    let mut buf = [0u8; 25];
    stream.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"I can send a message too!");

    // Ensure that the client end of the stream is closed now.
    assert_eq!(stream.read(&mut buf).await?, 0);

    // Also ensure that additional connections do not produce any data.
    let mut stream = TcpStream::connect(addr).await?;
    assert_eq!(stream.read(&mut buf).await?, 0);

    Ok(())
}

#[rstest]
#[case(None, Some("my secret"))]
#[case(Some("my secret"), None)]
#[tokio::test]
async fn mismatched_secret(
    #[case] server_secret: Option<&str>,
    #[case] client_secret: Option<&str>,
) {
    let _guard = SERIAL_GUARD.lock().await;

    let _server = spawn_server(server_secret)
        .await
        .expect("server should start");
    assert!(spawn_client(client_secret).await.is_err());
}

#[tokio::test]
async fn invalid_address() -> Result<()> {
    // We don't need the serial guard for this test because it doesn't create a server.
    async fn check_address(to: &str, use_secret: bool) -> Result<()> {
        match Client::new("127.0.0.1", 5000, to, 0, use_secret.then_some("a secret")).await {
            Ok(_) => Err(anyhow!("expected error for {to}, use_secret={use_secret}")),
            Err(_) => Ok(()),
        }
    }
    tokio::try_join!(
        check_address("google.com", false),
        check_address("google.com", true),
        check_address("nonexistent.domain.for.demonstration", false),
        check_address("nonexistent.domain.for.demonstration", true),
        check_address("malformed !$uri$%", false),
        check_address("malformed !$uri$%", true),
    )?;
    Ok(())
}

#[tokio::test]
async fn very_long_frame() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;

    let _server = spawn_server(None).await?;
    let mut attacker = TcpStream::connect(("127.0.0.1", CONTROL_PORT)).await?;

    // Slowly send a very long frame.
    for _ in 0..10 {
        let result = attacker.write_all(&[42u8; 100000]).await;
        if result.is_err() {
            return Ok(());
        }
        time::sleep(Duration::from_millis(10)).await;
    }
    panic!("did not exit after a 1 MB frame");
}

#[tokio::test]
async fn client_reconnects_after_control_eof() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;
    wait_for_control_port_closed().await?;

    let local_listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = local_listener.local_addr()?.port();
    let remote_listener = TcpListener::bind("127.0.0.1:0").await?;
    let remote_port = remote_listener.local_addr()?.port();
    drop(remote_listener);

    let fake_control = TcpListener::bind(("127.0.0.1", CONTROL_PORT)).await?;
    let fake_task = tokio::spawn(async move {
        let (stream, _) = fake_control.accept().await?;
        let mut stream = Delimited::new(stream);
        match stream.recv_timeout().await? {
            Some(ClientMessage::Hello(port)) => assert_eq!(port, 0),
            other => return Err(anyhow!("unexpected client message: {other:?}")),
        }
        stream.send(ServerMessage::Hello(remote_port)).await?;
        anyhow::Ok(())
    });

    let client = Client::new("127.0.0.1", local_port, "127.0.0.1", 0, None).await?;
    let remote_addr = ([127, 0, 0, 1], client.remote_port()).into();
    let client_task = tokio::spawn(client.listen());
    fake_task.await??;
    wait_for_control_port_closed().await?;

    let _server = spawn_server(None).await?;
    let service = tokio::spawn(echo_connections(local_listener));

    wait_for_roundtrip(remote_addr, b"recovered").await?;

    client_task.abort();
    service.abort();
    Ok(())
}

#[tokio::test]
async fn client_reconnects_after_invalid_control_frame() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;
    wait_for_control_port_closed().await?;

    let local_listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = local_listener.local_addr()?.port();
    let remote_listener = TcpListener::bind("127.0.0.1:0").await?;
    let remote_port = remote_listener.local_addr()?.port();
    drop(remote_listener);

    let fake_control = TcpListener::bind(("127.0.0.1", CONTROL_PORT)).await?;
    let fake_task = tokio::spawn(async move {
        let (stream, _) = fake_control.accept().await?;
        let mut stream = Delimited::new(stream);
        match stream.recv_timeout().await? {
            Some(ClientMessage::Hello(port)) => assert_eq!(port, remote_port),
            other => return Err(anyhow!("unexpected client message: {other:?}")),
        }
        stream.send(ServerMessage::Hello(remote_port)).await?;
        let mut parts = stream.into_parts();
        parts.io.write_all(&[42u8; 1024]).await?;
        time::sleep(Duration::from_millis(50)).await;
        anyhow::Ok(())
    });

    let client = Client::new("127.0.0.1", local_port, "127.0.0.1", remote_port, None).await?;
    let remote_addr = ([127, 0, 0, 1], client.remote_port()).into();
    let client_task = tokio::spawn(client.listen());
    fake_task.await??;
    wait_for_control_port_closed().await?;

    let _server = spawn_server(None).await?;
    let service = tokio::spawn(echo_connections(local_listener));

    wait_for_roundtrip(remote_addr, b"recovered").await?;

    client_task.abort();
    service.abort();
    Ok(())
}

#[test]
#[should_panic]
fn empty_port_range() {
    let min_port = 5000;
    let max_port = 3000;
    let _ = Server::new(min_port..=max_port, None);
}

#[tokio::test]
async fn half_closed_tcp_stream() -> Result<()> {
    // Check that "half-closed" TCP streams will not result in spontaneous hangups.
    let _guard = SERIAL_GUARD.lock().await;

    let _server = spawn_server(None).await?;
    let (listener, addr) = spawn_client(None).await?;

    let (mut cli, (mut srv, _)) = tokio::try_join!(TcpStream::connect(addr), listener.accept())?;

    // Send data before half-closing one of the streams.
    let mut buf = b"message before shutdown".to_vec();
    cli.write_all(&buf).await?;

    // Only close the write half of the stream. This is a half-closed stream. In the
    // TCP protocol, it is represented as a FIN packet on one end. The entire stream
    // is only closed after two FINs are exchanged and ACKed by the other end.
    cli.shutdown().await?;

    srv.read_exact(&mut buf).await?;
    assert_eq!(buf, b"message before shutdown");
    assert_eq!(srv.read(&mut buf).await?, 0); // EOF

    // Now make sure that the other stream can still send data, despite
    // half-shutdown on client->server side.
    let mut buf = b"hello from the other side!".to_vec();
    srv.write_all(&buf).await?;
    cli.read_exact(&mut buf).await?;
    assert_eq!(buf, b"hello from the other side!");

    // We don't have to think about CLOSE_RD handling because that's not really
    // part of the TCP protocol, just the POSIX streams API. It is implemented by
    // the OS ignoring future packets received on that stream.

    Ok(())
}

#[tokio::test]
async fn tunnel_stats_report_bytes_and_connections() -> Result<()> {
    use ltr_cli::client::TunnelEvent;
    use tokio::sync::mpsc;

    let _guard = SERIAL_GUARD.lock().await;
    let _server = spawn_server(None).await?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let client = Client::new_with_events(
        "127.0.0.1",
        local_port,
        "127.0.0.1",
        0,
        None,
        Some(event_tx),
    )
    .await?;
    let remote_addr = ([127, 0, 0, 1], client.remote_port()).into();
    tokio::spawn(client.listen());
    let echo = tokio::spawn(run_echo_service(listener, 1));

    let payload = b"tunnel-stats-payload";
    roundtrip(remote_addr, payload).await?;
    echo.await??;

    // The periodic stats ticker emits snapshots at most a second later.
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    let mut latest = None;
    while std::time::Instant::now() < deadline {
        while let Ok(event) = event_rx.try_recv() {
            if let TunnelEvent::Stats(stats) = event {
                latest = Some(stats);
            }
        }
        if let Some(stats) = latest {
            if stats.bytes_in >= payload.len() as u64
                && stats.bytes_out >= payload.len() as u64
                && stats.active_connections == 0
            {
                break;
            }
        }
        time::sleep(Duration::from_millis(50)).await;
    }

    let stats = latest.expect("stats event should arrive");
    assert!(
        stats.bytes_in >= payload.len() as u64,
        "bytes_in should count visitor traffic, got {stats:?}"
    );
    assert!(
        stats.bytes_out >= payload.len() as u64,
        "bytes_out should count response traffic, got {stats:?}"
    );
    assert_eq!(stats.active_connections, 0, "connection guard releases");
    Ok(())
}

#[tokio::test]
async fn requested_occupied_port_falls_back_to_free_port() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;
    let _server = spawn_server(None).await?;
    let (listener, first_addr) = spawn_client(None).await?;
    // The first tunnel's echo service also sees the liveness check the relay
    // sends when the second client asks for its port.
    tokio::spawn(echo_connections(listener));

    // Request the port already held by the first tunnel. The first client is
    // alive, proves it when the relay asks, and keeps its port; the relay
    // reassigns a free one to the second client instead of rejecting it.
    let second_listener = TcpListener::bind("127.0.0.1:0").await?;
    let second_client = Client::new(
        "127.0.0.1",
        second_listener.local_addr()?.port(),
        "127.0.0.1",
        first_addr.port(),
        None,
    )
    .await
    .expect("client should connect despite the occupied port");
    assert_ne!(
        second_client.remote_port(),
        first_addr.port(),
        "occupied port must not be handed out twice"
    );
    let second_addr: SocketAddr = ([127, 0, 0, 1], second_client.remote_port()).into();
    tokio::spawn(echo_connections(second_listener));
    tokio::spawn(second_client.listen());

    // The first tunnel still owns its port and keeps forwarding.
    wait_for_roundtrip(first_addr, b"first").await?;
    wait_for_roundtrip(second_addr, b"second").await?;
    Ok(())
}

#[tokio::test]
async fn silent_holder_loses_its_port_to_a_new_client() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;
    let _server = spawn_server(None).await?;

    // A tunnel whose client never answers, like one left behind by a machine
    // that went away without closing its control connection.
    let probe = TcpListener::bind("127.0.0.1:0").await?;
    let port = probe.local_addr()?.port();
    drop(probe);
    let mut silent = spawn_silent_holder(port).await?;

    // A fixed port must be recoverable: the relay asks the holder to prove it
    // is alive, waits, then hands the port to the client requesting it.
    let (listener, addr) = spawn_client_requesting(port, None).await?;
    assert_eq!(
        addr.port(),
        port,
        "an unresponsive holder must give up its port"
    );
    tokio::spawn(echo_connections(listener));

    wait_for_roundtrip(addr, b"taken over").await?;
    wait_for_eof(&mut silent).await?;
    Ok(())
}

/// Claims `port` on the relay and answers liveness challenges only after
/// `answer_after`, the way a client that is alive but slow to reach the relay
/// looks. Signals `held` once the port is its own and `hung_up` if the relay
/// closes its control connection.
async fn spawn_slow_holder(
    port: u16,
    answer_after: Duration,
    held: oneshot::Sender<()>,
    hung_up: oneshot::Sender<()>,
) -> Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", CONTROL_PORT)).await?;
    let mut control = Delimited::new(stream);
    control.send(ClientMessage::Hello(port)).await?;
    match control.recv_timeout().await? {
        Some(ServerMessage::Hello(assigned)) => assert_eq!(assigned, port),
        other => return Err(anyhow!("unexpected relay reply: {other:?}")),
    }
    let _ = held.send(());
    loop {
        match control.recv().await? {
            Some(ServerMessage::Heartbeat) => {}
            Some(ServerMessage::Connection(id)) => {
                time::sleep(answer_after).await;
                let answer = TcpStream::connect(("127.0.0.1", CONTROL_PORT)).await?;
                let mut answer = Delimited::new(answer);
                answer.send(ClientMessage::Accept(id)).await?;
                // The relay closes the answer as soon as it arrives.
                let _ = answer.recv::<ServerMessage>().await;
            }
            Some(other) => return Err(anyhow!("unexpected relay frame: {other:?}")),
            None => {
                let _ = hung_up.send(());
                return Ok(());
            }
        }
    }
}

#[tokio::test]
async fn slow_but_live_holder_keeps_its_port() -> Result<()> {
    let _guard = SERIAL_GUARD.lock().await;
    let _server = spawn_server(None).await?;

    let probe = TcpListener::bind("127.0.0.1:0").await?;
    let port = probe.local_addr()?.port();
    drop(probe);
    let (held_tx, held_rx) = oneshot::channel();
    let (hung_up_tx, mut hung_up_rx) = oneshot::channel();
    // Slower than a client on a fast link, quicker than one that is gone. A
    // tight liveness window would treat it as dead and take its port away.
    tokio::spawn(spawn_slow_holder(
        port,
        Duration::from_millis(2500),
        held_tx,
        hung_up_tx,
    ));
    held_rx.await?;

    let (listener, second_addr) = spawn_client_requesting(port, None).await?;
    assert_ne!(
        second_addr.port(),
        port,
        "a holder that answers, even late, keeps its port"
    );
    tokio::spawn(echo_connections(listener));

    wait_for_roundtrip(second_addr, b"second").await?;
    // The relay waited for the answer and never hung up on the slow holder.
    assert!(
        time::timeout(Duration::from_millis(500), &mut hung_up_rx)
            .await
            .is_err(),
        "the relay closed the control connection of a live holder"
    );
    Ok(())
}

#[tokio::test]
async fn client_reports_reassigned_remote_port() -> Result<()> {
    use ltr_cli::client::TunnelEvent;
    use tokio::sync::mpsc;

    let _guard = SERIAL_GUARD.lock().await;
    wait_for_control_port_closed().await?;

    let local_listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = local_listener.local_addr()?.port();
    let probe = TcpListener::bind("127.0.0.1:0").await?;
    let first_port = probe.local_addr()?.port();
    drop(probe);

    // A stand-in relay gives the client the port it asks for, then hangs up on
    // command so the client has to reconnect.
    let (hangup_tx, hangup_rx) = oneshot::channel::<()>();
    let fake_control = TcpListener::bind(("127.0.0.1", CONTROL_PORT)).await?;
    let fake_task = tokio::spawn(async move {
        let (stream, _) = fake_control.accept().await?;
        // Free the control port for the real relay; the accepted stream stays open.
        drop(fake_control);
        let mut stream = Delimited::new(stream);
        match stream.recv_timeout().await? {
            Some(ClientMessage::Hello(port)) => assert_eq!(port, first_port),
            other => return Err(anyhow!("unexpected client message: {other:?}")),
        }
        stream.send(ServerMessage::Hello(first_port)).await?;
        let _ = hangup_rx.await;
        anyhow::Ok(())
    });

    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let client = Client::new_with_events(
        "127.0.0.1",
        local_port,
        "127.0.0.1",
        first_port,
        None,
        Some(event_tx),
    )
    .await?;
    assert_eq!(client.remote_port(), first_port);
    let client_task = tokio::spawn(client.listen());
    wait_for_control_port_closed().await?;

    // While the client is offline, a live tunnel takes its port.
    let _server = spawn_server(None).await?;
    let (drain, occupier_addr) = spawn_client_requesting(first_port, None).await?;
    assert_eq!(occupier_addr.port(), first_port);
    tokio::spawn(drain_connections(drain));
    tokio::spawn(echo_connections(local_listener));

    hangup_tx
        .send(())
        .map_err(|_| anyhow!("stand-in relay already finished"))?;
    fake_task.await??;

    // The reconnect cannot get the port back, and the client must say so
    // rather than keep publishing the old endpoint.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let reassigned = loop {
        match time::timeout(Duration::from_millis(50), event_rx.recv()).await {
            Ok(Some(TunnelEvent::RemotePort(port))) => break port,
            Ok(Some(_)) => {}
            Ok(None) => return Err(anyhow!("event stream closed before a new port")),
            Err(_) if std::time::Instant::now() < deadline => {}
            Err(_) => return Err(anyhow!("no remote port event before timeout")),
        }
    };
    assert_ne!(
        reassigned, first_port,
        "occupied port must not be handed out twice"
    );

    let reassigned_addr: SocketAddr = ([127, 0, 0, 1], reassigned).into();
    wait_for_roundtrip(reassigned_addr, b"reassigned").await?;

    // The live holder answered the relay's check and kept its port.
    let reachable = time::timeout(Duration::from_secs(2), TcpStream::connect(occupier_addr)).await;
    assert!(reachable.is_ok_and(|result| result.is_ok()));

    client_task.abort();
    Ok(())
}
