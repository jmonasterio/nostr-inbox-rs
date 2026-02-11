use std::collections::HashMap;
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crossbeam_channel::{bounded, Receiver, Sender};
use parking_lot::{Mutex, RwLock};
use tracing::debug;
use tungstenite::{accept, Message, WebSocket};

use crate::protocol::Subscription;

pub type ConnectionId = u64;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// Maximum subscription ID length (prevent memory exhaustion)
pub const MAX_SUBSCRIPTION_ID_LEN: usize = 256;

/// Generate a unique connection ID
pub fn next_connection_id() -> ConnectionId {
    NEXT_CONN_ID.fetch_add(1, Ordering::SeqCst)
}

/// Connection error
#[derive(Debug)]
pub enum ConnectionError {
    Io(std::io::Error),
    WebSocket(tungstenite::Error),
    Handshake(String),
}

impl From<std::io::Error> for ConnectionError {
    fn from(e: std::io::Error) -> Self {
        ConnectionError::Io(e)
    }
}

impl From<tungstenite::Error> for ConnectionError {
    fn from(e: tungstenite::Error) -> Self {
        ConnectionError::WebSocket(e)
    }
}

impl std::fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "IO error: {}", e),
            Self::WebSocket(e) => write!(f, "WebSocket error: {}", e),
            Self::Handshake(e) => write!(f, "Handshake error: {}", e),
        }
    }
}

/// Outbound message channel for a connection
#[derive(Clone)]
pub struct OutboundSender {
    tx: Sender<String>,
}

impl OutboundSender {
    pub fn send(&self, msg: String) -> Result<(), crossbeam_channel::SendError<String>> {
        self.tx.send(msg)
    }
}

/// Connection metadata (subscriptions, outbound channel, auth)
pub struct ConnectionState {
    pub id: ConnectionId,
    pub subscriptions: HashMap<String, Subscription>,
    pub outbound: OutboundSender,
    /// NIP-42 authentication challenge sent to client
    pub auth_challenge: Option<String>,
    /// Authenticated pubkey (if NIP-42 auth succeeded)
    pub authenticated_pubkey: Option<String>,
}

impl ConnectionState {
    /// Queue a message to be sent
    pub fn send(&self, text: &str) -> Result<(), crossbeam_channel::SendError<String>> {
        self.outbound.send(text.to_string())
    }

    /// Check if connection is authorized to write (for NIP-42)
    pub fn is_authorized(&self, authorized_pubkeys: &[String]) -> bool {
        if authorized_pubkeys.is_empty() {
            // No auth required if list is empty
            return true;
        }

        if let Some(pubkey) = &self.authenticated_pubkey {
            authorized_pubkeys.contains(pubkey)
        } else {
            false
        }
    }

    /// Set authenticated pubkey after successful NIP-42 auth
    pub fn set_authenticated(&mut self, pubkey: String) {
        self.authenticated_pubkey = Some(pubkey);
    }

    /// Add a subscription (with length validation)
    pub fn add_subscription(&mut self, sub: Subscription) -> bool {
        if sub.id.len() > MAX_SUBSCRIPTION_ID_LEN {
            return false;
        }
        self.subscriptions.insert(sub.id.clone(), sub);
        true
    }

    /// Remove a subscription
    pub fn remove_subscription(&mut self, sub_id: &str) -> Option<Subscription> {
        self.subscriptions.remove(sub_id)
    }
}

/// Active WebSocket connection handler
pub struct Connection {
    pub id: ConnectionId,
    websocket: WebSocket<TcpStream>,
}

impl Connection {
    pub fn new(stream: TcpStream) -> Result<Self, ConnectionError> {
        // Set blocking mode for WebSocket handshake
        stream.set_nonblocking(false)?;
        let websocket =
            accept(stream).map_err(|e| ConnectionError::Handshake(format!("{:?}", e)))?;

        Ok(Self {
            id: next_connection_id(),
            websocket,
        })
    }

    /// Start the connection with a shared WebSocket protected by mutex.
    /// Returns the ConnectionState for the registry and the ConnectionReader.
    pub fn start(mut self) -> (ConnectionState, ConnectionReader) {
        let (outbound_tx, outbound_rx) = bounded::<String>(1000);
        let conn_id = self.id;

        // Set a read timeout so the read loop doesn't hold the mutex forever
        // This allows the writer thread to acquire the lock periodically
        let _ = self
            .websocket
            .get_mut()
            .set_read_timeout(Some(Duration::from_millis(50)));

        // Wrap WebSocket in Arc<Mutex<>> for safe sharing between reader and writer
        let ws = Arc::new(Mutex::new(self.websocket));
        let ws_writer = ws.clone();

        // Spawn writer thread
        thread::Builder::new()
            .name(format!("conn-{}-writer", conn_id))
            .spawn(move || {
                writer_loop(conn_id, ws_writer, outbound_rx);
            })
            .expect("spawn writer thread");

        let state = ConnectionState {
            id: conn_id,
            subscriptions: HashMap::new(),
            outbound: OutboundSender { tx: outbound_tx },
            auth_challenge: None,
            authenticated_pubkey: None,
        };

        let reader = ConnectionReader { id: conn_id, ws };

        (state, reader)
    }
}

/// Writer loop - drains outbound channel and sends to WebSocket
fn writer_loop(
    conn_id: ConnectionId,
    ws: Arc<Mutex<WebSocket<TcpStream>>>,
    outbound_rx: Receiver<String>,
) {
    loop {
        // Try to receive with timeout to allow checking if we should exit
        match outbound_rx.recv_timeout(Duration::from_millis(100)) {
            Ok(msg) => {
                let mut ws = ws.lock();
                if let Err(e) = ws.send(Message::Text(msg)) {
                    debug!("Write error on conn {}: {}", conn_id, e);
                    break;
                }
                if let Err(e) = ws.flush() {
                    debug!("Flush error on conn {}: {}", conn_id, e);
                    break;
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                // Check if channel is disconnected
                if outbound_rx.is_empty() && outbound_rx.len() == 0 {
                    // Channel might be closing, continue to check
                    continue;
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                debug!("Outbound channel closed for conn {}", conn_id);
                break;
            }
        }
    }
    debug!("Writer thread ended for conn {}", conn_id);
}

/// Reader half of a connection
pub struct ConnectionReader {
    pub id: ConnectionId,
    ws: Arc<Mutex<WebSocket<TcpStream>>>,
}

impl ConnectionReader {
    /// Read a message (with timeout to allow writer access to mutex)
    pub fn read(&mut self) -> Result<Option<Vec<u8>>, tungstenite::Error> {
        // Use loop instead of recursion to prevent stack overflow
        loop {
            let mut ws = self.ws.lock();
            match ws.read() {
                Ok(Message::Text(text)) => return Ok(Some(text.into_bytes())),
                Ok(Message::Binary(data)) => return Ok(Some(data)),
                Ok(Message::Close(_)) => return Ok(None),
                Ok(Message::Ping(data)) => {
                    // Send pong and continue reading
                    let _ = ws.send(Message::Pong(data));
                    let _ = ws.flush();
                    // Release lock and continue loop
                    drop(ws);
                    continue;
                }
                Ok(Message::Pong(_)) => {
                    // Ignore pongs, continue reading
                    drop(ws);
                    continue;
                }
                Ok(Message::Frame(_)) => {
                    // Ignore raw frames, continue reading
                    drop(ws);
                    continue;
                }
                Err(tungstenite::Error::Io(ref e))
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    // Timeout - release lock and retry to allow writer access
                    drop(ws);
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Thread-safe connection registry with count limit
pub struct ConnectionRegistry {
    connections: RwLock<HashMap<ConnectionId, Arc<RwLock<ConnectionState>>>>,
    max_connections: usize,
}

impl ConnectionRegistry {
    pub fn new(max_connections: usize) -> Self {
        Self {
            connections: RwLock::new(HashMap::new()),
            max_connections,
        }
    }

    /// Try to insert a connection. Returns None if at capacity.
    pub fn try_insert(&self, state: ConnectionState) -> Option<Arc<RwLock<ConnectionState>>> {
        let mut connections = self.connections.write();
        if connections.len() >= self.max_connections {
            return None;
        }
        let id = state.id;
        let state = Arc::new(RwLock::new(state));
        connections.insert(id, state.clone());
        Some(state)
    }

    pub fn remove(&self, id: ConnectionId) -> Option<Arc<RwLock<ConnectionState>>> {
        self.connections.write().remove(&id)
    }

    pub fn get(&self, id: ConnectionId) -> Option<Arc<RwLock<ConnectionState>>> {
        self.connections.read().get(&id).cloned()
    }

    pub fn all(&self) -> Vec<Arc<RwLock<ConnectionState>>> {
        self.connections.read().values().cloned().collect()
    }

    pub fn count(&self) -> usize {
        self.connections.read().len()
    }
}

impl Default for ConnectionRegistry {
    fn default() -> Self {
        Self::new(1000)
    }
}
