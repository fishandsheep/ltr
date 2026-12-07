//! Per-tunnel runtime: status, events, logs, and run-argument conversion.

#![allow(missing_docs)]

use std::collections::VecDeque;

use tokio::{sync::oneshot, task::JoinHandle};

use crate::client::{LocalArgs, TunnelEvent, TunnelStatsSnapshot, DEFAULT_MAX_ACTIVE_CONNECTIONS};

use super::session::{
    now_rfc3339, ServiceProto, SystemTunnelRole, TunnelConfig, TunnelInfo, TunnelKind, TunnelStatus,
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunnelRole {
    User,
    WebConsole,
    Ssh,
}

impl From<SystemTunnelRole> for TunnelRole {
    fn from(value: SystemTunnelRole) -> Self {
        match value {
            SystemTunnelRole::WebConsole => TunnelRole::WebConsole,
            SystemTunnelRole::Ssh => TunnelRole::Ssh,
        }
    }
}

pub(crate) struct TunnelRuntime {
    pub(crate) id: String,
    pub(crate) config: TunnelConfig,
    pub(crate) status: TunnelStatus,
    pub(crate) remote_port: Option<u16>,
    pub(crate) error: Option<String>,
    pub(crate) kind: TunnelKind,
    pub(crate) role: TunnelRole,
    /// Whether this definition originated as a user tunnel and stays persisted
    /// even while temporarily adopted by a managed system tunnel.
    pub(crate) persisted_user: bool,
    pub(crate) locked: bool,
    pub(crate) display_url: Option<String>,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
    pub(crate) shutdown_tx: Option<oneshot::Sender<()>>,
    pub(crate) handle: Option<JoinHandle<()>>,
    pub(crate) logs: VecDeque<String>,
    pub(crate) max_log_lines: usize,
    pub(crate) stats: TunnelStatsSnapshot,
    pub(crate) service_proto: Option<ServiceProto>,
}

impl std::fmt::Debug for TunnelRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TunnelRuntime")
            .field("id", &self.id)
            .field("config", &self.config)
            .field("status", &self.status)
            .field("remote_port", &self.remote_port)
            .field("error", &self.error)
            .field("kind", &self.kind)
            .field("role", &self.role)
            .field("persisted_user", &self.persisted_user)
            .field("locked", &self.locked)
            .field("display_url", &self.display_url)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("logs", &self.logs)
            .field("max_log_lines", &self.max_log_lines)
            .field("stats", &self.stats)
            .field("service_proto", &self.service_proto)
            .field(
                "shutdown_tx",
                &self.shutdown_tx.as_ref().map(|_| "[active]"),
            )
            .field("handle", &self.handle.as_ref().map(|_| "[active]"))
            .finish()
    }
}

impl TunnelRuntime {
    pub(crate) fn view(&self) -> TunnelInfo {
        TunnelInfo {
            id: self.id.clone(),
            config: self.config.public(),
            status: self.status,
            remote_port: self.remote_port,
            error: self.error.clone(),
            has_secret: self.config.secret.is_some(),
            kind: self.kind,
            locked: self.locked,
            display_url: self.display_url.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            service_proto: self.service_proto,
            stats: self.stats,
            pid: None,
        }
    }

    pub(crate) fn apply_event(&mut self, event: TunnelEvent) -> Option<(TunnelRole, String, u16)> {
        match event {
            TunnelEvent::Log(message) => {
                self.push_log(message);
                None
            }
            TunnelEvent::Stats(stats) => {
                self.stats = stats;
                None
            }
            TunnelEvent::Started { remote_port } => {
                self.status = TunnelStatus::Running;
                self.remote_port = remote_port;
                self.error = None;
                self.touch();
                if let Some(remote_port) = remote_port {
                    self.push_log(format!("remote port assigned: {remote_port}"));
                }
                self.note_unavailable_port(remote_port, "is already in use; using");
                self.system_remote(remote_port)
            }
            TunnelEvent::RemotePort(remote_port) => {
                if self.remote_port != Some(remote_port) {
                    self.push_log(format!("remote port reassigned: {remote_port}"));
                    if self.role == TunnelRole::WebConsole {
                        self.display_url =
                            Some(format!("https://{}:{remote_port}", self.config.to));
                    }
                }
                self.remote_port = Some(remote_port);
                self.touch();
                self.note_unavailable_port(
                    Some(remote_port),
                    "is still in use; the relay assigned",
                );
                self.system_remote(Some(remote_port))
            }
            TunnelEvent::Stopped => {
                self.status = TunnelStatus::Stopped;
                self.shutdown_tx = None;
                self.touch();
                self.push_log("tunnel stopped".to_string());
                None
            }
            TunnelEvent::Failed(message) => {
                self.status = TunnelStatus::Failed;
                self.remote_port = None;
                self.error = Some(message.clone());
                self.shutdown_tx = None;
                self.touch();
                self.push_log(format!("error: {message}"));
                None
            }
        }
    }

    /// The relay reassigns occupied ports; surface the change so the
    /// requested port is never silently missing. `why` completes
    /// "Remote port N …" for whichever happened.
    fn note_unavailable_port(&mut self, remote_port: Option<u16>, why: &'static str) {
        if let (Some(requested), Some(actual)) = (self.config.port, remote_port) {
            if requested != 0 && actual != requested {
                let note = format!("Remote port {requested} {why} {actual}");
                self.push_log(note.clone());
                println!("{note}");
            }
        }
    }

    /// System tunnels publish their remote endpoint on the session.
    fn system_remote(&self, remote_port: Option<u16>) -> Option<(TunnelRole, String, u16)> {
        remote_port
            .filter(|_| self.role != TunnelRole::User)
            .map(|remote_port| (self.role, self.config.to.clone(), remote_port))
    }

    pub(crate) fn push_log(&mut self, message: String) {
        self.logs.push_back(message);
        while self.logs.len() > self.max_log_lines {
            self.logs.pop_front();
        }
        self.updated_at = now_rfc3339();
    }

    pub(crate) fn touch(&mut self) {
        self.updated_at = now_rfc3339();
    }
}

impl From<TunnelConfig> for LocalArgs {
    fn from(value: TunnelConfig) -> Self {
        Self {
            local_port: value.local_port,
            local_host: value.local_host,
            to: value.to,
            port: value.port.unwrap_or(0),
            secret: value.secret,
            no_tls: false,
            tls_ca: None,
            tls_fingerprint: None,
            tls_server_name: None,
            tls_client_cert: None,
            tls_client_key: None,
            max_connections: DEFAULT_MAX_ACTIVE_CONNECTIONS,
        }
    }
}
