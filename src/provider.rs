//! Show-provider client (`zebra.show.v1`).
//!
//! Registers the `firewall`, `ipsec`, `vrrp`, `dhcp` and `process` show trees with
//! zebra-rs and pumps its orders to the backend tasks: `show firewall …`
//! typed at the zebra-rs CLI is answered from this process.
//! Re-registers with backoff whenever the stream drops (zebra-rs
//! restart), so provider coverage follows the daemon's lifetime.

use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;

use crate::api::ShowRequest;
use crate::endpoint::{RECONNECT_DELAY, connect_retry};
use crate::pb::show::show_provider_service_client::ShowProviderServiceClient;
use crate::pb::show::{ProviderMessage, Register, ShowChunk, ShowOrder, provider_message};

/// The show channel of each backend task.
pub struct Backends {
    pub firewall: mpsc::Sender<ShowRequest>,
    pub ipsec: mpsc::Sender<ShowRequest>,
    pub vrrp: mpsc::Sender<ShowRequest>,
    /// `show dhcp relay …` and `show dhcpv6 relay …` (the relay backend).
    pub dhcp: mpsc::Sender<ShowRequest>,
    /// `show dhcp server …` and `show dhcpv6 server …` (the Kea backend).
    pub dhcp_server: mpsc::Sender<ShowRequest>,
    /// `show process` and `start|stop|restart process` (the registry).
    pub process: mpsc::Sender<ShowRequest>,
}

impl Backends {
    /// The backend serving `path`, by its prefix.
    fn route(&self, path: &str) -> Option<&mpsc::Sender<ShowRequest>> {
        if matches!(
            path,
            "/show/process" | "/start/process" | "/stop/process" | "/restart/process"
        ) {
            Some(&self.process)
        } else if path.starts_with("/show/firewall") {
            Some(&self.firewall)
        } else if path.starts_with("/show/vpn/ipsec") {
            Some(&self.ipsec)
        } else if path.starts_with("/show/vrrp") {
            Some(&self.vrrp)
        } else if path.starts_with("/show/dhcp/server") || path.starts_with("/show/dhcpv6/server") {
            Some(&self.dhcp_server)
        } else if path.starts_with("/show/dhcp") {
            // Also `/show/dhcpv6`.
            Some(&self.dhcp)
        } else {
            None
        }
    }
}

fn register_message() -> ProviderMessage {
    ProviderMessage {
        msg: Some(provider_message::Msg::Register(Register {
            name: vec![
                "firewall".to_string(),
                "ipsec".to_string(),
                "vrrp".to_string(),
                "dhcp".to_string(),
                "process".to_string(),
            ],
        })),
    }
}

fn chunk_message(id: u64, text: String) -> ProviderMessage {
    ProviderMessage {
        msg: Some(provider_message::Msg::Chunk(ShowChunk {
            id,
            text,
            eof: true,
        })),
    }
}

pub async fn run(host: String, backends: Backends) {
    loop {
        let channel = connect_retry(&host).await;
        let mut client = ShowProviderServiceClient::new(channel);

        let (out_tx, out_rx) = mpsc::channel::<ProviderMessage>(16);
        if out_tx.send(register_message()).await.is_err() {
            continue;
        }
        let mut orders = match client.provide(ReceiverStream::new(out_rx)).await {
            Ok(response) => response.into_inner(),
            Err(err) => {
                tracing::warn!("show provider registration failed: {err}; retrying");
                tokio::time::sleep(RECONNECT_DELAY).await;
                continue;
            }
        };
        // A `debug` line: at `info` a start with nothing to report is
        // quiet. The BDD features wait for it, so their node scripts run
        // insomnia with `RUST_LOG=info,insomnia=debug`.
        tracing::debug!("show provider registered (firewall, ipsec, vrrp, dhcp, process)");

        loop {
            match orders.message().await {
                Ok(Some(order)) => dispatch(order, &backends, &out_tx).await,
                Ok(None) => break,
                Err(err) => {
                    tracing::warn!("show provider stream error: {err}");
                    break;
                }
            }
        }
        tracing::warn!("show provider stream ended; re-registering");
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

/// Route one order to its backend and spawn the answer relay. The
/// relay task keeps the order loop free while the backend renders,
/// and guarantees exactly one eof chunk per order even when the
/// backend is gone (dropped oneshot).
async fn dispatch(order: ShowOrder, backends: &Backends, out_tx: &mpsc::Sender<ProviderMessage>) {
    let Some(backend) = backends.route(&order.path) else {
        let _ = out_tx
            .send(chunk_message(
                order.id,
                String::from("% Unknown show command\n"),
            ))
            .await;
        return;
    };

    let (resp_tx, resp_rx) = oneshot::channel();
    let request = ShowRequest {
        path: order.path,
        args: order.args,
        json: order.json,
        resp: resp_tx,
    };
    if backend.send(request).await.is_err() {
        let _ = out_tx
            .send(chunk_message(
                order.id,
                String::from("% show handler not running\n"),
            ))
            .await;
        return;
    }
    let out_tx = out_tx.clone();
    let id = order.id;
    tokio::spawn(async move {
        let text = resp_rx
            .await
            .unwrap_or_else(|_| String::from("% show handler not running\n"));
        let _ = out_tx.send(chunk_message(id, text)).await;
    });
}
