//! irondagd refuses a command line it can't read before it opens anything, and prints
//! an RPC API key only when it made one.

#[path = "common/ports.rs"]
mod ports;

use ports::free_port;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Runs irondagd in an empty directory and returns its exit code and stderr.
fn run(args: &[&str]) -> (Option<i32>, String) {
    let dir = tempfile::tempdir().unwrap();
    run_in(dir.path(), args)
}

/// Runs irondagd in `dir`. A node that starts instead of refusing is killed after
/// 30 s and fails the test.
fn run_in(dir: &Path, args: &[&str]) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_irondagd"))
        .args(args)
        .current_dir(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if started.elapsed() > Duration::from_secs(30) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("irondagd {:?} started instead of refusing", args);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !dir.join("data").exists(),
        "irondagd {:?} created a data dir",
        args
    );
    (output.status.code(), stderr)
}

#[test]
fn a_misspelled_flag_stops_the_node() {
    let (code, stderr) = run(&["--disble-mining"]);
    assert_eq!(code, Some(1), "{}", stderr);
    assert!(stderr.contains("--disble-mining"), "{}", stderr);
}

/// The node used to take `gpu` and mine on the CPU, and the config file took any name.
#[test]
fn a_mining_backend_the_node_does_not_have_stops_it() {
    let (code, stderr) = run(&["--mining-backend", "gpu"]);
    assert_eq!(code, Some(1), "{}", stderr);
    assert!(stderr.contains("GPU mining is not implemented"), "{stderr}");

    for name in ["gpu", "cpuu"] {
        let dir = tempfile::tempdir().unwrap();
        let config = format!("mining_backend = \"{name}\"\n");
        std::fs::write(dir.path().join("node.toml"), config).unwrap();
        let (code, stderr) = run_in(dir.path(), &["--config", "node.toml"]);
        assert_eq!(code, Some(1), "{}", stderr);
        assert!(stderr.contains("[config] Mining backend"), "{stderr}");
        assert!(stderr.contains(name), "{stderr}");
    }
}

#[test]
fn a_flag_without_its_value_stops_the_node() {
    let (code, stderr) = run(&["--disable-mining", "--port"]);
    assert_eq!(code, Some(1), "{}", stderr);
    assert!(stderr.contains("--port"), "{}", stderr);
}

#[test]
fn a_bad_port_stops_the_node() {
    let (code, stderr) = run(&["--rpc-port", "85466"]);
    assert_eq!(code, Some(1), "{}", stderr);
    assert!(stderr.contains("--rpc-port"), "{}", stderr);
}

#[test]
fn a_bad_miner_address_in_the_config_file_stops_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("node.toml");
    std::fs::write(&config, "miner_address = \"0x1234\"\n").unwrap();
    // By name from the config's folder, and by full path from another one.
    for path in ["node.toml", config.to_str().unwrap()] {
        let from = tempfile::tempdir().unwrap();
        let cwd = if path == "node.toml" {
            dir.path()
        } else {
            from.path()
        };
        let (code, stderr) = run_in(cwd, &["--config", path, "--disable-mining"]);
        assert_eq!(code, Some(1), "{}", stderr);
        assert!(stderr.contains("miner address"), "{}", stderr);
    }
}

#[test]
fn a_bad_peer_stops_the_node() {
    for flag in ["--peer", "--bootstrap-peer"] {
        let (code, stderr) = run(&["--disable-mining", flag, "node.example:8080"]);
        assert_eq!(code, Some(1), "{}", stderr);
        assert!(stderr.contains(flag), "{}", stderr);
    }
}

#[test]
fn a_bad_idle_timeout_stops_the_node() {
    for bad in ["2m", "4", "301"] {
        let (code, stderr) = run(&["--disable-mining", "--quic-idle-timeout", bad]);
        assert_eq!(code, Some(1), "{}", stderr);
        assert!(stderr.contains("--quic-idle-timeout"), "{}", stderr);
    }
}

/// The command line refused all of these. The config file dropped a bad `advertise`
/// without a word, skipped a bad peer or `public_ip` with a warning, and had no limits
/// on most numbers.
#[test]
fn a_bad_value_in_the_config_file_stops_the_node() {
    for (line, name) in [
        ("advertise = \"node.example:8080\"", "advertise"),
        ("public_ip = \"192.0.2\"", "public_ip"),
        (
            "bootstrap_peers = [\"node.example:8080\"]",
            "bootstrap_peers",
        ),
        ("peers = [\"192.0.2.1\"]", "peers"),
        ("max_peers = 1001", "max_peers"),
        ("chain_id = 0", "chain_id"),
        ("ghostdag_k = 0", "ghostdag_k"),
        ("quic_idle_timeout_secs = 0", "quic_idle_timeout_secs"),
        ("rpc_rate_limit = 0", "rpc_rate_limit"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("node.toml"), line).unwrap();
        let (code, stderr) = run_in(dir.path(), &["--config", "node.toml", "--disable-mining"]);
        assert_eq!(code, Some(1), "{line}: {stderr}");
        assert!(stderr.contains(name), "{line}: {stderr}");
    }
}

/// A running irondagd, stopped when dropped.
struct Running(std::process::Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Waits until something answers on this RPC port, and returns its address.
fn wait_for_rpc(port: &str) -> String {
    let started = Instant::now();
    let address = format!("127.0.0.1:{port}");
    while TcpStream::connect(&address).is_err() {
        assert!(started.elapsed() < Duration::from_secs(60), "no RPC");
        std::thread::sleep(Duration::from_millis(100));
    }
    address
}

/// The reply to one call without parameters, sent with this extra header line.
fn post(address: &str, header: &str, method: &str) -> String {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
    let mut stream = TcpStream::connect(address).unwrap();
    write!(
        stream,
        "POST / HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    reply
}

/// Starts a node on its own chain with `args`, waits until its RPC
/// answers, and returns what it printed by then and its replies to `eth_gasPrice`, which
/// needs the key: without a key, then with `key`.
fn start_and_ask(args: &[&str], key: &str) -> (Vec<String>, [String; 2]) {
    let ports = [(); 2].map(|_| free_port().to_string());
    let dir = tempfile::tempdir().unwrap();
    let mut node = Running(
        Command::new(env!("CARGO_BIN_EXE_irondagd"))
            .args(["--chain-id", "1", "--disable-mining", "--port", &ports[0]])
            .args(["--rpc-port", &ports[1]])
            .args(args)
            .env_remove("IRONDAG_API_KEY")
            .current_dir(dir.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let stdout = node.0.stdout.take().unwrap();
    let (sender, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = sender.send(line);
        }
    });
    let address = wait_for_rpc(&ports[1]);
    let ask = |header: &str| post(&address, header, "eth_gasPrice");
    let replies = [ask(""), ask(&format!("X-API-Key: {key}\r\n"))];
    (lines.try_iter().collect(), replies)
}

/// The node used to print a random key at every start, also when it then used the
/// configured one.
#[test]
fn a_node_with_a_configured_key_prints_no_other() {
    let key = "configured-key-for-this-test-0123456789";
    let (lines, [without, with]) = start_and_ask(&["--rpc-api-key", key], key);
    assert!(
        !lines.iter().any(|line| line.contains("RPC API KEY")),
        "{lines:?}"
    );
    assert!(!lines.iter().any(|line| line.contains(key)), "{lines:?}");
    assert!(without.contains("Unauthorized"), "{without}");
    assert!(with.contains("\"result\""), "{with}");
}

/// The desktop wallet and log files show colour codes as junk characters.
#[test]
fn a_log_that_goes_to_a_program_has_no_colour_codes() {
    let (lines, _) = start_and_ask(&[], "not-the-key");
    assert!(lines.iter().any(|line| line.contains("INFO")), "{lines:?}");
    let coloured = lines.iter().find(|line| line.contains('\x1b'));
    assert_eq!(coloured, None);
}

#[test]
fn a_node_without_a_configured_key_prints_the_one_it_made() {
    let (lines, [without, _]) = start_and_ask(&[], "not-the-key");
    let printed = lines
        .iter()
        .filter(|line| line.contains("RPC API KEY"))
        .count();
    assert_eq!(printed, 1, "{lines:?}");
    assert!(without.contains("Unauthorized"), "{without}");
}

/// Snapshots go in the node's data directory. They went into the folder the node was
/// started from, which in a container is not on the volume that keeps the chain.
#[test]
fn snapshots_are_kept_in_the_data_directory() {
    let key = "configured-key-for-this-test-0123456789";
    let ports = [(); 2].map(|_| free_port().to_string());
    let dir = tempfile::tempdir().unwrap();
    let _node = Running(
        Command::new(env!("CARGO_BIN_EXE_irondagd"))
            .args(["--chain-id", "1", "--disable-mining", "--port", &ports[0]])
            .args(["--rpc-port", &ports[1], "--data-dir", "chain"])
            .env("IRONDAG_API_KEY", key)
            .current_dir(dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let address = wait_for_rpc(&ports[1]);
    let header = format!("X-API-Key: {key}\r\n");

    let created = post(&address, &header, "irondag_createSnapshot");
    assert!(created.contains("\"success\":true"), "{created}");
    let folder = dir.path().join("chain").join("snapshots");
    assert_eq!(std::fs::read_dir(folder).unwrap().count(), 1);
    assert!(!dir.path().join("snapshots").exists());

    let listed = post(&address, &header, "irondag_listSnapshots");
    assert!(listed.contains("\"count\":1"), "{listed}");
}

/// The node used to drop such a key without a word. The warning names it and leaves out
/// its value, which can be a secret.
#[test]
fn a_config_key_the_node_does_not_have_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("node.toml");
    let secret = "value-of-a-misspelled-key-0123456789";
    std::fs::write(
        &config,
        format!("max_peers = 7\nrpc_api_kye = \"{secret}\"\n[network]\nport = 1\n"),
    )
    .unwrap();
    let (lines, _) = start_and_ask(&["--config", config.to_str().unwrap()], "not-the-key");
    let ignored: Vec<_> = lines.iter().filter(|l| l.contains("ignoring")).collect();
    assert_eq!(ignored.len(), 2, "{lines:?}");
    assert!(ignored[0].contains("'network'"), "{ignored:?}");
    assert!(ignored[1].contains("'rpc_api_kye'"), "{ignored:?}");
    assert!(!lines.iter().any(|l| l.contains(secret)), "{lines:?}");
    assert!(
        lines.iter().any(|l| l.contains("[config] max_peers = 7")),
        "{lines:?}"
    );
}

/// The node used to start without its saved peers and not say so.
#[test]
fn an_unreadable_peers_file_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("peers.json"), "[\n  \"192.0.2.1:80").unwrap();
    let data_dir = dir.path().to_str().unwrap();
    let (lines, _) = start_and_ask(&["--data-dir", data_dir], "not-the-key");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("Starting without the saved peers") && l.contains("peers.json")),
        "{lines:?}"
    );
}

/// A bare IP:PORT is a peer to dial. Any other bare word is reported, and the value of
/// a flag is neither. `--http-api-port` does nothing, but a start command with it works.
#[test]
fn a_bare_address_is_dialed_as_a_peer() {
    let dir = tempfile::tempdir().unwrap();
    let ports = [(); 2].map(|_| free_port().to_string());
    let mut node = Running(
        Command::new(env!("CARGO_BIN_EXE_irondagd"))
            .args(["--chain-id", "1", "--disable-mining", "--port", &ports[0]])
            .args(["--rpc-port", &ports[1]])
            .args(["127.0.0.1:9", "stray", "--public-ip", "192.0.2.1"])
            .args(["--quic-idle-timeout", "60", "--http-api-port", "8081"])
            .current_dir(dir.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let stdout = node.0.stdout.take().unwrap();
    let (sender, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = sender.send(line);
        }
    });
    let mut warned = Vec::new();
    let mut ignored = Vec::new();
    let mut configured = false;
    loop {
        let line = lines
            .recv_timeout(Duration::from_secs(60))
            .expect("the address must be dialed");
        if line.contains("Unrecognized positional argument") {
            warned.push(line);
        } else if line.contains("is ignored") {
            ignored.push(line);
        } else if line.contains("Bootstrap peer: 127.0.0.1:9") {
            configured = true;
        } else if line.contains("Connecting to 1 bootstrap peers") {
            break;
        }
    }
    assert!(configured);
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(warned[0].contains("'stray'"), "{warned:?}");
    assert_eq!(ignored.len(), 1, "{ignored:?}");
    assert!(ignored[0].contains("--http-api-port"), "{ignored:?}");
}
