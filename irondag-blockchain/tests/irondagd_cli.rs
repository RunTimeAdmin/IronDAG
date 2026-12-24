//! irondagd refuses a command line it can't read before it opens anything.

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
    // validate_path only takes relative paths, so the test runs from the
    // config's directory.
    let (code, stderr) = run_in(dir.path(), &["--config", "node.toml", "--disable-mining"]);
    assert_eq!(code, Some(1), "{}", stderr);
    assert!(stderr.contains("miner address"), "{}", stderr);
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
