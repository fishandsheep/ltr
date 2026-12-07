//! Server implementation for the LTR service.

use std::net::{IpAddr, Ipv4Addr};
use std::{io, ops::RangeInclusive, sync::Arc, sync::Mutex, time::Duration};

use anyhow::Result;
use dashmap::DashMap;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::{
    sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore},
    time::{sleep, timeout, MissedTickBehavior},
};
use tracing::{info, info_span, warn, Instrument};
use uuid::Uuid;

use crate::auth::Authenticator;
use crate::shared::{configure_tcp_stream, ClientMessage, Delimited, ServerMessage, CONTROL_PORT};
use crate::transport::{self, BoxedStream, ServerTlsConfig};
use crate::OnReady;

const MAX_CONTROL_CONNECTIONS: usize = 1024;
const MAX_PENDING_CONNECTIONS: usize = 1024;

/// Interval between heartbeats on a tunnel's control connection.
const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(500);

/// Upper bound for writing one control frame. Control frames are a few bytes,
/// so a write only stalls once the client has stopped acknowledging data for
/// long enough to fill the socket buffer, which means it is gone.
const CONTROL_SEND_TIMEOUT: Duration = Duration::from_secs(1);

/// Time a tunnel holder gets to answer a liveness challenge before its port
/// is handed to the client asking for it.
///
/// The answer is a fresh control connection, which costs the holder at least
/// three round trips to the relay plus whatever its platform adds: Windows
/// takes about two seconds merely to refuse the first address `localhost`
/// resolves to. A window that is too tight evicts a live client and takes
/// its port away, the very thing the challenge exists to prevent. A generous
/// one only costs time when the holder really is gone.
const CHALLENGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Time an evicted holder gets to drop its listener before the relay gives up
/// on the takeover. It exceeds [`CONTROL_SEND_TIMEOUT`] so a holder that is
/// stuck writing to its own dead client still gets to notice the eviction.
const EVICT_TIMEOUT: Duration = Duration::from_secs(2);

/// Message sent to the task serving one tunnel listener.
enum HolderSignal {
    /// Forward this connection id to the client: a live one answers with
    /// `Accept` on a fresh control connection.
    Challenge(Uuid),
    /// Drop the listener; the port is being handed to another client.
    Evict,
}

/// Handle on the task serving one tunnel listener, used when another client
/// requests the same port.
#[derive(Clone)]
struct PortClaim {
    /// Identifies this claim so a task only ever removes its own.
    id: Uuid,
    signals: mpsc::UnboundedSender<HolderSignal>,
    /// Resolves once the holder has dropped its listener.
    released: watch::Receiver<()>,
}

/// Owns a tunnel listener for the lifetime of a control connection. The field
/// order matters: the listener is dropped, closing the port, before the
/// channel that announces the release is closed.
struct HeldListener {
    listener: TcpListener,
    /// Only matters when dropped: closing the channel announces the release.
    _released: watch::Sender<()>,
}

/// State structure for the server.
pub struct Server {
    /// Range of TCP ports that can be forwarded.
    port_range: RangeInclusive<u16>,

    /// Optional secret used to authenticate clients.
    auth: Option<Authenticator>,

    /// Pending data sockets indexed by protocol connection ID.
    conns: Arc<DashMap<Uuid, (TcpStream, OwnedSemaphorePermit)>>,
    pending_connection_limit: Arc<Semaphore>,
    control_connection_limit: Arc<Semaphore>,

    /// Live tunnel listeners by remote port.
    claims: Arc<DashMap<u16, PortClaim>>,

    /// Outstanding liveness challenges, by the connection id they carry.
    challenges: Arc<DashMap<Uuid, oneshot::Sender<()>>>,

    /// IP address where the control server will bind to.
    bind_addr: IpAddr,

    /// IP address where tunnels will listen on.
    bind_tunnels: IpAddr,

    /// Optional TLS adapter for the shared control port.
    tls: Option<ServerTlsConfig>,

    /// Optional callback fired once the control listener is bound.
    on_ready: Option<Mutex<OnReady>>,
}

impl Server {
    /// Create a new server with a specified minimum port number.
    pub fn new(port_range: RangeInclusive<u16>, secret: Option<&str>) -> Self {
        assert!(!port_range.is_empty(), "must provide at least one port");
        Server {
            port_range,
            conns: Arc::new(DashMap::new()),
            pending_connection_limit: Arc::new(Semaphore::new(MAX_PENDING_CONNECTIONS)),
            control_connection_limit: Arc::new(Semaphore::new(MAX_CONTROL_CONNECTIONS)),
            claims: Arc::new(DashMap::new()),
            challenges: Arc::new(DashMap::new()),
            auth: secret.map(Authenticator::new),
            bind_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            bind_tunnels: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            tls: None,
            on_ready: None,
        }
    }

    /// Set the IP address where the control server will bind.
    pub fn set_bind_addr(&mut self, bind_addr: IpAddr) {
        self.bind_addr = bind_addr;
    }

    /// Set the IP address where public tunnel listeners will bind.
    pub fn set_bind_tunnels(&mut self, bind_tunnels: IpAddr) {
        self.bind_tunnels = bind_tunnels;
    }

    /// Enable TLS on the control port. Once set, plaintext peers are rejected.
    pub fn set_tls(&mut self, tls: ServerTlsConfig) {
        self.tls = Some(tls);
    }

    /// Set a callback fired once the control listener is bound and the
    /// server enters its accept loop.
    pub fn set_on_ready(&mut self, on_ready: OnReady) {
        self.on_ready = Some(Mutex::new(on_ready));
    }

    /// Start the server, listening for new connections.
    pub async fn listen(mut self) -> Result<()> {
        let on_ready = self
            .on_ready
            .take()
            .map(Mutex::into_inner)
            .map(|on_ready| on_ready.expect("on-ready lock should not be poisoned"));
        let this = Arc::new(self);
        let listener = TcpListener::bind((this.bind_addr, CONTROL_PORT)).await?;
        info!(addr = ?this.bind_addr, "server listening");
        if this.auth.is_none() {
            warn!("server authentication is disabled; set LTR_SECRET or `ltr conf set secret` for a restricted relay");
        }
        if let Some(on_ready) = on_ready {
            on_ready();
        }

        loop {
            let (stream, addr) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(err) => {
                    warn!(%err, "failed to accept control connection; retrying");
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let permit = match Arc::clone(&this.control_connection_limit).try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    warn!(?addr, "control connection limit reached");
                    drop(stream);
                    continue;
                }
            };
            let this = Arc::clone(&this);
            tokio::spawn(
                async move {
                    let _permit = permit;
                    info!("incoming connection");
                    let stream = match transport::accept(stream, this.tls.as_ref()).await {
                        Ok(stream) => stream,
                        Err(err) => {
                            warn!(%err, "transport handshake failed");
                            return;
                        }
                    };
                    if let Err(err) = this.handle_connection(stream).await {
                        warn!(%err, "connection exited with error");
                    } else {
                        info!("connection exited");
                    }
                }
                .instrument(info_span!("control", ?addr)),
            );
        }
    }

    /// Binds the public listener for a client, honouring a requested port.
    ///
    /// A requested port held by one of this relay's own tunnels is taken over
    /// when its holder cannot prove it is alive (see [`Server::take_over`]).
    /// A port held by anything else, or by a live client, falls back to a
    /// random available port; the assigned port is reported back through the
    /// Hello message so the client can surface the change.
    async fn create_listener(&self, port: u16) -> Result<TcpListener, &'static str> {
        let try_bind = |port: u16| async move {
            TcpListener::bind((self.bind_tunnels, port))
                .await
                .map_err(|err| match err.kind() {
                    io::ErrorKind::AddrInUse => "port already in use",
                    io::ErrorKind::PermissionDenied => "permission denied",
                    _ => "failed to bind to port",
                })
        };
        // Client requests a specific port number outside the allowed range.
        if port > 0 && !self.port_range.contains(&port) {
            return Err("client port number not in allowed range");
        }
        if port > 0 {
            match try_bind(port).await {
                Ok(listener) => return Ok(listener),
                Err("port already in use") => {
                    // A port held by one of this relay's own tunnels is taken
                    // back when its holder cannot prove it is alive.
                    if self.take_over(port).await {
                        if let Ok(listener) = try_bind(port).await {
                            return Ok(listener);
                        }
                    }
                }
                Err(err) => return Err(err),
            }
        }
        // Bind to 150 random port numbers. We choose this value because in
        // order to find a free port with probability at least 1-δ, when ε proportion
        // of the ports are currently available, it suffices to check approximately -2 ln(δ) / ε
        // independently and uniformly chosen ports (up to a second-order term in ε).
        //
        // Checking 150 times gives us 99.999% success at utilizing 85% of ports under these
        // conditions, when ε=0.15 and δ=0.00001.
        for _ in 0..150 {
            let port = fastrand::u16(self.port_range.clone());
            match try_bind(port).await {
                Ok(listener) => return Ok(listener),
                Err(_) => continue,
            }
        }
        Err("failed to find an available port")
    }

    /// Frees a port held by one of this relay's tunnels for a new client.
    ///
    /// The holder is first asked to prove it is alive: the relay forwards it a
    /// connection id, and a live client answers with `Accept` within
    /// [`CHALLENGE_TIMEOUT`]. A live holder keeps its port and this returns
    /// `false`. A holder that stays silent, typically a client whose machine
    /// went away without closing its control connection, is told to release
    /// the listener; this returns `true` once the listener is gone. Ports
    /// held by other processes are not this relay's to take.
    async fn take_over(&self, port: u16) -> bool {
        // Clone and drop the map guard before awaiting: the holder removes its
        // own claim on exit, which needs the write lock this guard would hold.
        let Some(claim) = self.claims.get(&port).map(|entry| entry.clone()) else {
            return false;
        };
        let challenge = Uuid::new_v4();
        let (alive_tx, alive_rx) = oneshot::channel();
        self.challenges.insert(challenge, alive_tx);
        // A holder that is already exiting closed its signal channel; nothing
        // will answer, so skip straight to waiting for the release.
        let challenged = claim
            .signals
            .send(HolderSignal::Challenge(challenge))
            .is_ok();
        let alive = challenged && matches!(timeout(CHALLENGE_TIMEOUT, alive_rx).await, Ok(Ok(())));
        self.challenges.remove(&challenge);
        if alive {
            info!(port, "requested port is held by a live client");
            return false;
        }

        info!(port, "releasing tunnel port from an unresponsive client");
        let _ = claim.signals.send(HolderSignal::Evict);
        let mut released = claim.released.clone();
        // `changed` errs as soon as the holder closes the channel by dropping
        // its listener, including when that already happened.
        matches!(timeout(EVICT_TIMEOUT, released.changed()).await, Ok(Err(_)))
    }

    /// Sends one control frame, treating a stalled write like a dropped
    /// connection.
    async fn send_control(stream: &mut Delimited<BoxedStream>, message: ServerMessage) -> bool {
        timeout(CONTROL_SEND_TIMEOUT, stream.send(message))
            .await
            .is_ok_and(|result| result.is_ok())
    }

    /// Serves one tunnel: forwards incoming connections to the client until
    /// its control connection closes or the port is evicted.
    async fn serve_tunnel(
        &self,
        held: HeldListener,
        stream: &mut Delimited<BoxedStream>,
        port: u16,
        mut signals: mpsc::UnboundedReceiver<HolderSignal>,
    ) -> Result<()> {
        let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = heartbeat.tick() => {
                    // The heartbeat doubles as liveness detection: a frame that
                    // cannot be written means the client stopped reading.
                    if !Self::send_control(stream, ServerMessage::Heartbeat).await {
                        return Ok(());
                    }
                }
                signal = signals.recv() => match signal {
                    Some(HolderSignal::Challenge(id)) => {
                        if !Self::send_control(stream, ServerMessage::Connection(id)).await {
                            return Ok(());
                        }
                    }
                    Some(HolderSignal::Evict) => {
                        info!(port, "tunnel port released for a new client");
                        return Ok(());
                    }
                    None => return Ok(()),
                },
                // Clients never write on this connection after Hello, so a
                // finished read means the control connection was closed.
                message = stream.recv::<ClientMessage>() => {
                    if !matches!(message, Ok(Some(_))) {
                        return Ok(());
                    }
                }
                accepted = held.listener.accept() => {
                    let (stream2, addr) = match accepted {
                        Ok(accepted) => accepted,
                        Err(err) => {
                            warn!(%err, "failed to accept tunnel connection; retrying");
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let permit =
                        match Arc::clone(&self.pending_connection_limit).try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => {
                                warn!(?addr, "pending tunnel connection limit reached");
                                drop(stream2);
                                continue;
                            }
                        };
                    if let Err(err) = configure_tcp_stream(&stream2) {
                        warn!(%err, "failed to configure proxy connection");
                    }
                    info!(?addr, port, "new connection");

                    let id = Uuid::new_v4();
                    let conns = Arc::clone(&self.conns);

                    conns.insert(id, (stream2, permit));
                    tokio::spawn(async move {
                        // Remove stale entries to avoid memory leaks.
                        sleep(Duration::from_secs(10)).await;
                        if conns.remove(&id).is_some() {
                            warn!(%id, "removed stale connection");
                        }
                    });
                    if !Self::send_control(stream, ServerMessage::Connection(id)).await {
                        return Ok(());
                    }
                }
            }
        }
    }

    async fn handle_connection(&self, stream: BoxedStream) -> Result<()> {
        let mut stream = Delimited::new(stream);
        if let Some(auth) = &self.auth {
            if let Err(err) = auth.server_handshake(&mut stream).await {
                warn!(%err, "server handshake failed");
                stream.send(ServerMessage::Error(err.to_string())).await?;
                return Ok(());
            }
        }

        match stream.recv_timeout().await? {
            Some(ClientMessage::Authenticate(_)) => {
                warn!("unexpected authenticate");
                Ok(())
            }
            Some(ClientMessage::Hello(port)) => {
                let listener = match self.create_listener(port).await {
                    Ok(listener) => listener,
                    Err(err) => {
                        stream.send(ServerMessage::Error(err.into())).await?;
                        return Ok(());
                    }
                };
                let host = listener.local_addr()?.ip();
                let port = listener.local_addr()?.port();
                info!(?host, ?port, "new client");
                stream.send(ServerMessage::Hello(port)).await?;

                let (signals, signal_rx) = mpsc::unbounded_channel();
                let (released, released_rx) = watch::channel(());
                let claim_id = Uuid::new_v4();
                self.claims.insert(
                    port,
                    PortClaim {
                        id: claim_id,
                        signals,
                        released: released_rx,
                    },
                );
                let held = HeldListener {
                    listener,
                    _released: released,
                };
                let result = self.serve_tunnel(held, &mut stream, port, signal_rx).await;
                self.claims
                    .remove_if(&port, |_, claim| claim.id == claim_id);
                result
            }
            Some(ClientMessage::Accept(id)) => {
                // The answer to a liveness challenge: the holder is alive and
                // there is nothing to forward.
                if self
                    .challenges
                    .remove(&id)
                    .is_some_and(|(_, alive)| alive.send(()).is_ok())
                {
                    info!(%id, "tunnel holder answered its liveness challenge");
                    return Ok(());
                }
                info!(%id, "forwarding connection");
                match self.conns.remove(&id) {
                    Some((_, (mut stream2, _permit))) => {
                        let mut parts = stream.into_parts();
                        debug_assert!(parts.write_buf.is_empty(), "framed write buffer not empty");
                        stream2.write_all(&parts.read_buf).await?;
                        tokio::io::copy_bidirectional(&mut parts.io, &mut stream2).await?;
                    }
                    None => warn!(%id, "missing connection"),
                }
                Ok(())
            }
            None => Ok(()),
        }
    }
}
