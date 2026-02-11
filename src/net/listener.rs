use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crossbeam_channel::Sender;
use tracing::{debug, error, info, warn};

use crate::auth::AuthChallenge;
use crate::protocol::RelayMessage;
use crate::queue::{InEvent, Sequencer};

use super::connection::{Connection, ConnectionId, ConnectionReader, ConnectionRegistry};

/// TCP listener and connection manager
pub struct Listener {
    addr: String,
    sequencer: Arc<Sequencer>,
    input_tx: Sender<InEvent>,
    registry: Arc<ConnectionRegistry>,
    running: Arc<AtomicBool>,
    authorized_pubkeys: Vec<String>,
}

impl Listener {
    pub fn new(
        addr: String,
        sequencer: Arc<Sequencer>,
        input_tx: Sender<InEvent>,
        registry: Arc<ConnectionRegistry>,
        running: Arc<AtomicBool>,
        authorized_pubkeys: Vec<String>,
    ) -> Self {
        Self {
            addr,
            sequencer,
            input_tx,
            registry,
            running,
            authorized_pubkeys,
        }
    }

    /// Start accepting connections (blocking)
    pub fn run(&self) -> std::io::Result<()> {
        let listener = TcpListener::bind(&self.addr)?;
        listener.set_nonblocking(true)?;

        info!("Listening on {}", self.addr);

        while self.running.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, addr)) => {
                    info!("New connection from {}", addr);
                    self.handle_new_connection(stream);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    // No pending connections, sleep briefly
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    error!("Accept error: {}", e);
                }
            }
        }

        info!("Listener stopped");
        Ok(())
    }

    fn handle_new_connection(&self, stream: TcpStream) {
        // Set stream to blocking with timeout for WebSocket handshake
        // Timeout prevents a slow/malicious client from blocking the accept loop
        if let Err(e) = stream.set_nonblocking(false) {
            error!("Failed to set stream blocking: {}", e);
            return;
        }
        if let Err(e) = stream.set_read_timeout(Some(Duration::from_secs(5))) {
            error!("Failed to set read timeout: {}", e);
            return;
        }
        if let Err(e) = stream.set_write_timeout(Some(Duration::from_secs(5))) {
            error!("Failed to set write timeout: {}", e);
            return;
        }

        // Perform WebSocket upgrade
        let conn = match Connection::new(stream) {
            Ok(c) => c,
            Err(e) => {
                error!("WebSocket handshake failed: {}", e);
                return;
            }
        };

        let conn_id = conn.id;

        // Split connection into state (for registry) and reader
        let (state, reader) = conn.start();

        // Register connection state (may reject if at capacity)
        if self.registry.try_insert(state).is_none() {
            warn!("Connection limit reached, rejecting connection {}", conn_id);
            return;
        }

        // Send AUTH challenge if authentication is required
        if !self.authorized_pubkeys.is_empty() {
            let challenge = AuthChallenge::new();
            if let Some(conn_arc) = self.registry.get(conn_id) {
                let mut conn = conn_arc.write();
                conn.auth_challenge = Some(challenge.challenge.clone());

                let auth_msg = RelayMessage::Auth {
                    challenge: challenge.challenge,
                };
                if let Err(e) = conn.send(&auth_msg.to_json()) {
                    warn!("Failed to send AUTH challenge to conn {}: {}", conn_id, e);
                }
            }
        }

        // Spawn read loop thread
        let sequencer = self.sequencer.clone();
        let input_tx = self.input_tx.clone();
        let registry = self.registry.clone();
        let running = self.running.clone();

        thread::Builder::new()
            .name(format!("conn-{}-reader", conn_id))
            .spawn(move || {
                connection_read_loop(conn_id, reader, sequencer, input_tx, registry, running);
            })
            .expect("spawn reader thread");
    }
}

/// Read loop for a single connection
fn connection_read_loop(
    conn_id: ConnectionId,
    mut reader: ConnectionReader,
    sequencer: Arc<Sequencer>,
    input_tx: Sender<InEvent>,
    registry: Arc<ConnectionRegistry>,
    running: Arc<AtomicBool>,
) {
    debug!("Starting read loop for connection {}", conn_id);

    while running.load(Ordering::SeqCst) {
        let payload = match reader.read() {
            Ok(Some(data)) => data,
            Ok(None) => {
                debug!("Connection {} closed", conn_id);
                break;
            }
            Err(e) => {
                warn!("Read error on connection {}: {}", conn_id, e);
                break;
            }
        };

        // Assign sequence number BEFORE enqueueing (critical for ordering)
        let seq = sequencer.next();

        let in_event = InEvent::new(seq, conn_id, payload);

        if input_tx.send(in_event).is_err() {
            error!("Input queue closed");
            break;
        }
    }

    // Cleanup - remove from registry
    registry.remove(conn_id);

    debug!("Read loop ended for connection {}", conn_id);
}
