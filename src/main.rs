use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use crossbeam_channel::bounded;
use tracing::{info, warn, Level};
use tracing_subscriber::FmtSubscriber;

use nostr_inbox_rs::config::Config;
use nostr_inbox_rs::net::{ConnectionRegistry, Listener};
use nostr_inbox_rs::queue::{ProcessResult, Sequencer};
use nostr_inbox_rs::storage::HybridStorage;
use nostr_inbox_rs::worker::{Broadcaster, Processor};

fn main() {
    // Initialize logging
    let subscriber = FmtSubscriber::builder()
        .with_max_level(Level::DEBUG)
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("setting default subscriber failed");

    // Load configuration (try file first, fallback to default)
    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "config.json".to_string());
    let config = Config::load_or_default(&config_path);
    if let Err(e) = config.validate() {
        tracing::error!("Invalid configuration: {}", e);
        std::process::exit(1);
    }
    info!("Starting Nostr relay on {}", config.bind_addr);
    info!("Database: {}", config.database_path);
    if !config.authorized_pubkeys.is_empty() {
        info!("NIP-42 auth enabled: {} authorized pubkeys", config.authorized_pubkeys.len());
    }

    // Shared state
    let running = Arc::new(AtomicBool::new(true));
    let sequencer = Arc::new(Sequencer::new());
    let registry = Arc::new(ConnectionRegistry::new(config.max_connections));

    // Create hybrid storage (SQLite + memory cache)
    let storage = Arc::new(
        HybridStorage::new(&config.database_path, config.default_ttl_hours, config.dedup_cache_size)
            .expect("Failed to initialize storage")
    );

    // Create bounded channels for backpressure
    let (input_tx, input_rx) = bounded(config.input_queue_size);
    let (output_tx, output_rx) = bounded::<ProcessResult>(config.output_queue_size);

    // Setup Ctrl+C handler
    let running_ctrlc = running.clone();
    ctrlc_handler(running_ctrlc);

    // Spawn processing worker thread
    let processor = Processor::new(
        input_rx,
        output_tx,
        storage.clone(),
        config.dedup_cache_size,
        registry.clone(),
        config.authorized_pubkeys.clone(),
    );
    let processor_handle = thread::Builder::new()
        .name("processor".to_string())
        .spawn(move || processor.run())
        .expect("failed to spawn processor thread");

    // Spawn broadcaster thread
    let relay_url = format!("ws://{}", config.bind_addr);
    let broadcaster = Broadcaster::new(
        output_rx,
        registry.clone(),
        storage.clone() as Arc<dyn nostr_inbox_rs::storage::Storage>,
        storage.clone(),
        config.authorized_pubkeys.clone(),
        relay_url,
    );
    let broadcaster_handle = thread::Builder::new()
        .name("broadcaster".to_string())
        .spawn(move || broadcaster.run())
        .expect("failed to spawn broadcaster thread");

    // Spawn GC worker thread for periodic cleanup
    let storage_gc = storage.clone();
    let running_gc = running.clone();
    let gc_handle = thread::Builder::new()
        .name("gc-worker".to_string())
        .spawn(move || {
            use std::time::Duration;
            info!("GC worker started");
            while running_gc.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_secs(300)); // Every 5 minutes
                match storage_gc.gc() {
                    Ok(deleted) => {
                        if deleted > 0 {
                            info!("GC: deleted {} expired events", deleted);
                        }
                    }
                    Err(e) => warn!("GC error: {}", e),
                }
            }
            info!("GC worker stopped");
        })
        .expect("failed to spawn GC thread");

    // Run network listener on main thread
    let listener = Listener::new(
        config.bind_addr.clone(),
        sequencer,
        input_tx,
        registry,
        running.clone(),
        config.authorized_pubkeys.clone(),
    );

    if let Err(e) = listener.run() {
        tracing::error!("Listener error: {}", e);
    }

    // Wait for worker threads to finish
    info!("Shutting down...");
    let _ = processor_handle.join();
    let _ = broadcaster_handle.join();
    let _ = gc_handle.join();

    info!("Relay stopped");
}

/// Setup Ctrl+C handler
fn ctrlc_handler(running: Arc<AtomicBool>) {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // On Unix, we could use signal handling
    }

    // Cross-platform: just poll in listener loop
    // For a proper implementation, consider the `ctrlc` crate
    thread::spawn(move || {
        // Simple stdin-based exit for testing
        let mut input = String::new();
        loop {
            input.clear();
            if std::io::stdin().read_line(&mut input).is_ok() {
                let cmd = input.trim();
                if cmd == "quit" || cmd == "exit" {
                    info!("Shutdown requested");
                    running.store(false, Ordering::SeqCst);
                    break;
                }
            }
        }
    });
}
