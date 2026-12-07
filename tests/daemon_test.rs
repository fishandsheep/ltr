//! End-to-end tests for `--front` and default background execution, driving
//! the compiled `ltr` binary directly.

#![cfg(unix)]

use std::{
    io::{BufRead, BufReader},
    net::TcpStream,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

/// Serializes tests that run a relay, since the control port is fixed.
static RELAY_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Spawns the ltr binary with isolated XDG/HOME state and piped output.
fn spawn_ltr(args: &[&str], root: &std::path::Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_ltr"))
        .args(args)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("HOME", root)
        .env_remove("LTR_FRONT")
        .env_remove("LTR_DAEMON_CHILD")
        .env_remove("LTR_DAEMON_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ltr binary should spawn")
}

/// Reads piped lines (stdout or stderr) through a channel so expectations can
/// time out instead of hanging the test suite.
fn line_reader<T: std::io::Read + Send + 'static>(pipe: Option<T>) -> mpsc::Receiver<String> {
    let Some(pipe) = pipe else {
        return mpsc::channel().1;
    };
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(pipe);
        for line in reader.lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    rx
}

fn recv_line(rx: &mpsc::Receiver<String>) -> String {
    rx.recv_timeout(Duration::from_secs(15))
        .expect("stdout line should arrive within timeout")
}

fn wait_for_connect(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("nothing listened on {addr}");
}

fn wait_for_refused(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(addr).is_err() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("{addr} should have stopped listening");
}

/// Parses the web console port out of the listening line.
fn web_port_from(line: &str) -> String {
    let port = line
        .rsplit(':')
        .next()
        .expect("listening line should carry the port");
    format!("127.0.0.1:{port}")
}

#[test]
fn front_mode_stays_in_foreground() {
    let root = std::env::temp_dir().join(format!(
        "ltr-front-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let mut child = spawn_ltr(&["--front", "--web-addr", "127.0.0.1:0"], &root);
    let rx = line_reader(child.stdout.take());

    let line = recv_line(&rx);
    assert!(line.starts_with("LTR web console listening on http://"));
    let addr = web_port_from(&line);
    wait_for_connect(&addr);

    // No daemon summary in front mode, and the process keeps running.
    assert!(rx.try_recv().is_err());
    assert!(child.try_wait().unwrap().is_none());

    child.kill().unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn default_mode_backgrounds_after_summary() {
    let root = std::env::temp_dir().join(format!(
        "ltr-daemon-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let mut child = spawn_ltr(&["--web-addr", "127.0.0.1:0"], &root);
    let rx = line_reader(child.stdout.take());

    let line = recv_line(&rx);
    assert!(line.starts_with("LTR web console listening on http://"));
    let addr = web_port_from(&line);

    let summary = recv_line(&rx);
    let pid: u32 = summary
        .strip_prefix("LTR running in background (pid ")
        .and_then(|rest| rest.strip_suffix(')'))
        .and_then(|pid| pid.parse().ok())
        .expect("summary should report the background pid");

    let logs = recv_line(&rx);
    let log_path = std::path::PathBuf::from(
        logs.strip_prefix("Logs: ")
            .expect("summary should report the log path"),
    );
    assert!(log_path.ends_with("logs/web.log"));

    let stop = recv_line(&rx);
    assert_eq!(stop, "Stop: ltr -s");

    // The marker never leaks to the terminal and the parent exits cleanly.
    assert!(rx.recv_timeout(Duration::from_secs(10)).is_err());
    let status = child.wait().unwrap();
    assert!(status.success());

    // The background child keeps serving and writes its logs to the file.
    wait_for_connect(&addr);
    assert!(log_path.exists());

    Command::new("kill")
        .arg(pid.to_string())
        .status()
        .expect("kill should run");
    wait_for_refused(&addr);
    let _ = std::fs::remove_dir_all(&root);
}

/// Runs the ltr binary to completion, returning combined output and exit code.
fn run_ltr_to_completion(args: &[&str], root: &std::path::Path) -> (String, Option<i32>) {
    let mut child = spawn_ltr(args, root);
    let rx = line_reader(child.stdout.take());
    let err_rx = line_reader(child.stderr.take());
    let mut out = String::new();
    while let Ok(line) = rx.recv_timeout(Duration::from_secs(15)) {
        out.push_str(&line);
        out.push('\n');
    }
    while let Ok(line) = err_rx.try_recv() {
        out.push_str(&line);
        out.push('\n');
    }
    let status = child.wait().unwrap();
    (out, status.code())
}

#[test]
fn list_and_stop_background_console() {
    let root = std::env::temp_dir().join(format!(
        "ltr-manage-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let mut child = spawn_ltr(&["--web-addr", "127.0.0.1:0"], &root);
    let rx = line_reader(child.stdout.take());
    let line = recv_line(&rx);
    assert!(line.starts_with("LTR web console listening on http://"));
    let port: u16 = line.rsplit(':').next().unwrap().parse().unwrap();
    let _ = recv_line(&rx); // running in background (pid ..)
    let _ = child.wait().unwrap();

    // -l lists the console instance.
    let (out, code) = run_ltr_to_completion(&["-l"], &root);
    assert_eq!(code, Some(0));
    assert!(out.contains("console"), "list output: {out}");
    assert!(
        out.contains(&format!("127.0.0.1:{port}")),
        "list output: {out}"
    );

    // -s stops it gracefully; the port goes away and the list empties.
    let (out, code) = run_ltr_to_completion(&["-s", &port.to_string()], &root);
    assert_eq!(code, Some(0), "stop output: {out}");
    assert!(out.contains("Stopped console"), "stop output: {out}");
    wait_for_refused(&format!("127.0.0.1:{port}"));

    let (out, code) = run_ltr_to_completion(&["-l"], &root);
    assert_eq!(code, Some(0));
    assert!(
        out.contains("No running LTR instances."),
        "list output: {out}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn stop_unknown_port_lists_instances() {
    let root = std::env::temp_dir().join(format!(
        "ltr-manage-none-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let (out, code) = run_ltr_to_completion(&["-s", "59999"], &root);
    assert_eq!(code, Some(1));
    assert!(
        out.contains("no running instance exposes port 59999"),
        "stop output: {out}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn pipe_to_head_exits_cleanly() {
    let root = std::env::temp_dir().join(format!(
        "ltr-pipe-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ltr"))
        .args(["conf", "get"])
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("HOME", &root)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert!(out.status.success(), "conf get should succeed");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn server_survives_stopped_client() {
    let _relay_guard = RELAY_GUARD.lock().unwrap();
    let root = std::env::temp_dir().join(format!(
        "ltr-sigpipe-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let (out, code) = run_ltr_to_completion(&["conf", "set", "to", "localhost"], &root);
    assert_eq!(code, Some(0), "conf set output: {out}");

    // Start the relay in the background.
    let mut server = spawn_ltr(&["server", "--no-tls"], &root);
    let rx = line_reader(server.stdout.take());
    let _ = recv_line(&rx); // LTR server listening on 0.0.0.0:7835
    let server_pid: u32 = recv_line(&rx)
        .strip_prefix("LTR running in background (pid ")
        .and_then(|rest| rest.strip_suffix(')'))
        .and_then(|pid| pid.parse().ok())
        .expect("server pid");
    let _ = server.wait().unwrap();

    // Expose a port, then stop it by port; the server must survive.
    let mut tunnel = spawn_ltr(&["8000", "--no-tls"], &root);
    let rx = line_reader(tunnel.stdout.take());
    let line = recv_line(&rx);
    let remote_port: u16 = line.rsplit(':').next().unwrap().parse().unwrap();
    let _ = tunnel.wait().unwrap();

    let (out, code) = run_ltr_to_completion(&["-s", &remote_port.to_string()], &root);
    assert_eq!(code, Some(0), "stop output: {out}");

    let (out, code) = run_ltr_to_completion(&["-l"], &root);
    assert_eq!(code, Some(0));
    assert!(
        out.contains(&format!("{server_pid}")),
        "server pid {server_pid} should still be listed, got: {out}"
    );

    let _ = run_ltr_to_completion(&["-s", "7835"], &root);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn web_instance_record_names_the_assigned_remote_port() {
    let _relay_guard = RELAY_GUARD.lock().unwrap();
    let root = std::env::temp_dir().join(format!(
        "ltr-web-record-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let (out, code) = run_ltr_to_completion(&["conf", "set", "to", "localhost"], &root);
    assert_eq!(code, Some(0), "conf set output: {out}");

    // Start the relay in the background. Console-managed tunnels always use
    // TLS, so the relay keeps its default.
    let mut server = spawn_ltr(&["server"], &root);
    let rx = line_reader(server.stdout.take());
    let mut listening = false;
    let server_pid: String = loop {
        let line = recv_line(&rx);
        if line.starts_with("LTR server listening on ") {
            listening = true;
        }
        if let Some(pid) = line
            .strip_prefix("LTR running in background (pid ")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            break pid.to_string();
        }
    };
    assert!(listening, "the relay should report its control listener");
    let server_pid: u32 = server_pid.parse().expect("server pid");
    let _ = server.wait().unwrap();

    // A live tunnel already holds the remote port the console will ask for.
    // The relay checks that it is alive, leaves it alone, and hands the
    // console a different port.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = probe.local_addr().unwrap().port();
    drop(probe);
    let mut holder = spawn_ltr(&["8000", "-p", &taken.to_string()], &root);
    let rx = line_reader(holder.stdout.take());
    let mut holding = false;
    loop {
        let line = recv_line(&rx);
        holding |= line.ends_with(&format!("localhost:{taken}"));
        if line.starts_with("LTR running in background (pid ") {
            break;
        }
    }
    let _ = holder.wait().unwrap();
    assert!(holding, "the first tunnel should hold port {taken}");

    let mut web = spawn_ltr(
        &["--web-addr", "127.0.0.1:0", "web", "-p", &taken.to_string()],
        &root,
    );
    let rx = line_reader(web.stdout.take());
    let mut startup = Vec::new();
    loop {
        let line = recv_line(&rx);
        if line.starts_with("LTR running in background (pid ") {
            break;
        }
        startup.push(line);
    }
    let _ = web.wait().unwrap();

    let remote: String = startup
        .iter()
        .rev()
        .find_map(|line| line.strip_prefix("Remote web console: https://localhost:"))
        .expect("the console reports the address the relay gave it")
        .to_string();
    assert_ne!(
        remote,
        taken.to_string(),
        "a port held by a live tunnel was handed out anyway"
    );

    // The listing must agree with the console, not with the port it asked
    // for, while the first tunnel keeps the port it was given.
    let (out, code) = run_ltr_to_completion(&["-l"], &root);
    assert_eq!(code, Some(0), "list output: {out}");
    let row = |kind: &str| {
        out.lines()
            .find(|line| line.split_whitespace().nth(1) == Some(kind))
            .unwrap_or_else(|| panic!("no {kind} row in list output: {out}"))
            .to_string()
    };
    let web_row = row("web");
    assert!(
        web_row.contains(&format!("localhost:{remote}")),
        "the web row should show the assigned port {remote}: {out}"
    );
    assert!(
        !web_row.contains(&format!("localhost:{taken}")),
        "the web row should not show the requested port {taken}: {out}"
    );
    assert!(
        row("tunnel").contains(&format!("localhost:{taken}")),
        "the first tunnel should still hold {taken}: {out}"
    );
    assert!(out.contains(&server_pid.to_string()), "list output: {out}");

    let _ = run_ltr_to_completion(&["-s", &remote], &root);
    let _ = run_ltr_to_completion(&["-s", &taken.to_string()], &root);
    let _ = run_ltr_to_completion(&["-s", "7835"], &root);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn duplicate_tunnel_exits_with_its_own_status() {
    let _relay_guard = RELAY_GUARD.lock().unwrap();
    let root = std::env::temp_dir().join(format!(
        "ltr-duplicate-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let (out, code) = run_ltr_to_completion(&["conf", "set", "to", "localhost"], &root);
    assert_eq!(code, Some(0), "conf set output: {out}");

    let mut server = spawn_ltr(&["server"], &root);
    let rx = line_reader(server.stdout.take());
    loop {
        let line = recv_line(&rx);
        if line.starts_with("LTR running in background (pid ") {
            break;
        }
    }
    let _ = server.wait().unwrap();

    let mut tunnel = spawn_ltr(&["8000"], &root);
    let rx = line_reader(tunnel.stdout.take());
    let mut remote_port = None;
    loop {
        let line = recv_line(&rx);
        if let Some(port) = line.strip_prefix("LTR local tunnel: 127.0.0.1:8000 -> localhost:") {
            remote_port = Some(port.to_string());
        }
        if line.starts_with("LTR running in background (pid ") {
            break;
        }
    }
    let _ = tunnel.wait().unwrap();
    let remote_port = remote_port.expect("the tunnel reports its remote port");

    // A second tunnel for the same local endpoint is refused with a status a
    // service manager can tell apart from a crash, so it stops restarting.
    let (out, code) = run_ltr_to_completion(&["8000"], &root);
    assert_eq!(
        code,
        Some(ltr_cli::cli::EXIT_DUPLICATE_TUNNEL),
        "output: {out}"
    );
    assert!(out.contains("already running"), "output: {out}");
    assert!(out.contains("ltr -s 8000"), "output: {out}");

    let (out, code) = run_ltr_to_completion(&["-s", &remote_port], &root);
    assert_eq!(code, Some(0), "stop output: {out}");
    let _ = run_ltr_to_completion(&["-s", "7835"], &root);
    let _ = std::fs::remove_dir_all(&root);
}
