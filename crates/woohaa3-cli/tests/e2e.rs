//! End-to-end tests for the real `woohaa3-cli` binary.
//!
//! Every test spawns `env!("CARGO_BIN_EXE_woohaa3-cli")` as a child process and
//! exercises the actual wire protocols:
//!
//! * newline-delimited JSON-RPC 2.0 over `serve --stdio`,
//! * JSON-RPC 2.0 over the Unix domain socket owned by `daemon start`,
//! * the `woohaa3-provider-v1` reference plugin in `examples/mock-provider`,
//! * workspace materialization through `workspace.prepare`,
//! * the offline `canvas` subcommands.
//!
//! The tests intentionally validate *every* line written to stdout is a valid
//! JSON-RPC 2.0 message (diagnostics belong on stderr), that the process tree is
//! reaped on shutdown, and that generated media lands on disk with a matching
//! SHA-256 digest instead of being inlined into JSON.

#![cfg(unix)]

use std::{
    env,
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, ExitStatus, Output, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, RecvTimeoutError, channel},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tempfile::TempDir;

/// The freshly built CLI binary under test.
const BIN: &str = env!("CARGO_BIN_EXE_woohaa3-cli");

/// Generous ceiling for a single JSON-RPC round trip / child shutdown.
const TIMEOUT: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crate lives at <repo>/crates/woohaa3-cli")
        .to_path_buf()
}

fn examples_dir() -> PathBuf {
    let dir = repo_root().join("examples");
    assert!(
        dir.join("mock-provider").join("extension.json").is_file(),
        "expected the reference mock provider at {}",
        dir.display()
    );
    fs::canonicalize(&dir).expect("canonicalize examples dir")
}

fn arg_list(args: &[String]) -> Vec<&OsStr> {
    args.iter().map(OsStr::new).collect()
}

fn run_cli_in(dir: &Path, args: &[String]) -> Output {
    Command::new(BIN)
        .args(arg_list(args))
        .current_dir(dir)
        .output()
        .unwrap_or_else(|error| panic!("failed to spawn {BIN} {args:?}: {error}"))
}

fn run_cli(args: &[String]) -> Output {
    run_cli_in(&env::temp_dir(), args)
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Parse a CLI invocation's stdout that is documented to be exactly one JSON line.
fn parse_single_json_stdout(output: &Output, context: &str) -> Value {
    assert!(
        output.status.success(),
        "{context} failed with {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout_text(output),
        stderr_text(output)
    );
    let text = stdout_text(output);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "{context} must print exactly one JSON line, got:\n{text}"
    );
    serde_json::from_str(lines[0])
        .unwrap_or_else(|error| panic!("{context} printed invalid JSON: {error}\n{}", lines[0]))
}

fn assert_no_panic(stderr: &str, context: &str) {
    for needle in ["panicked", "RUST_BACKTRACE", "thread 'main'"] {
        assert!(
            !stderr.contains(needle),
            "{context} must not panic (found {needle:?})\nstderr:\n{stderr}"
        );
    }
}

/// PIDs whose `/proc/<pid>/cmdline` contains `needle` (Linux-only orphan check).
fn pids_with_cmdline_containing(needle: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let printable = String::from_utf8_lossy(&cmdline).replace('\0', " ");
        if printable.contains(needle) {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

fn assert_no_orphans(needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let pids = pids_with_cmdline_containing(needle);
        if pids.is_empty() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("orphan processes still reference {needle:?}: {pids:?}");
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn pid_is_alive(pid: u32) -> bool {
    Path::new("/proc").join(pid.to_string()).exists()
}

/// Compare a JSON path field with an expected path, tolerating symlinked temp
/// roots (e.g. `/tmp` -> `/private/tmp`) by falling back to canonical paths.
fn assert_same_path(actual: &Value, expected: &Path, context: &str) {
    let Some(actual) = actual.as_str() else {
        panic!("{context}: expected a path string, got {actual}");
    };
    let actual_path = Path::new(actual);
    if actual_path == expected {
        return;
    }
    let canonical_actual = fs::canonicalize(actual_path).ok();
    let canonical_expected = fs::canonicalize(expected).ok();
    assert!(
        canonical_actual.is_some() && canonical_actual == canonical_expected,
        "{context}: expected path {} but got {actual}",
        expected.display()
    );
}

// ---------------------------------------------------------------------------
// Minimal SHA-256 (the crate has no test dependency that provides one and the
// task forbids touching Cargo.toml, so we implement the 32-byte digest here).
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in message.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    state.iter().map(|word| format!("{word:08x}")).collect()
}

#[test]
fn sha256_matches_known_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"the quick brown fox jumps over the lazy dog"),
        "05c6e08f1d9fdafa03147fcb8f82f124c76d2f70e3d989dc8aadb5e7d7450bec"
    );
    assert_eq!(
        sha256_hex(b"The quick brown fox jumps over the lazy dog"),
        "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
    );
    // Multi-block input and the two 56-byte padding-boundary cases.
    assert_eq!(
        sha256_hex(&[b'x'; 1000]),
        "44f8354494a5ba03ba1792a8d3e9c534c47a9181980fde7a3f44b06ef2ae7c7f"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 55]),
        "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 56]),
        "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 64]),
        "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
    );
}

// ---------------------------------------------------------------------------
// Validating JSON-RPC child process (used for `serve --stdio` and the plugin)
// ---------------------------------------------------------------------------

fn validate_jsonrpc_line(raw: &str) -> Result<Value, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("blank line written to stdout".to_owned());
    }
    let value: Value = serde_json::from_str(trimmed)
        .map_err(|error| format!("stdout line is not JSON ({error}): {trimmed}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| format!("stdout line is not a JSON object: {trimmed}"))?;
    match object.get("jsonrpc").and_then(Value::as_str) {
        Some("2.0") => {}
        other => {
            return Err(format!(
                "stdout line has bad jsonrpc version {other:?}: {trimmed}"
            ));
        }
    }
    if !object.contains_key("id") {
        return Err(format!("JSON-RPC message is missing `id`: {trimmed}"));
    }
    match (object.contains_key("result"), object.contains_key("error")) {
        (true, false) | (false, true) => {}
        _ => {
            return Err(format!(
                "JSON-RPC message must carry exactly one of result/error: {trimmed}"
            ));
        }
    }
    if let Some(error) = object.get("error") {
        if !error.get("code").map(Value::is_i64).unwrap_or(false) {
            return Err(format!("JSON-RPC error lacks an integer `code`: {trimmed}"));
        }
        if !error.get("message").map(Value::is_string).unwrap_or(false) {
            return Err(format!(
                "JSON-RPC error lacks a string `message`: {trimmed}"
            ));
        }
    }
    Ok(value)
}

struct JsonRpcChild {
    child: Child,
    stdin: Option<ChildStdin>,
    responses: Receiver<Result<Value, String>>,
    raw_stdout: Option<JoinHandle<Vec<String>>>,
    stderr_buf: Arc<Mutex<String>>,
    stderr_reader: Option<JoinHandle<()>>,
    next_id: u64,
    finished: bool,
}

impl JsonRpcChild {
    fn spawn(mut command: Command) -> Self {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn JSON-RPC child");
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");

        let (tx, responses) = channel();
        let raw_stdout = thread::spawn(move || {
            let mut collected = Vec::new();
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(line) => {
                        collected.push(line.clone());
                        let parsed = validate_jsonrpc_line(&line);
                        if tx.send(parsed).is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = tx.send(Err(format!("stdout read error: {error}")));
                        break;
                    }
                }
            }
            collected
        });

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&stderr_buf);
        let stderr_reader = thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                let mut guard = sink.lock().expect("stderr mutex poisoned");
                guard.push_str(&line);
                guard.push('\n');
            }
        });

        Self {
            child,
            stdin: Some(stdin),
            responses,
            raw_stdout: Some(raw_stdout),
            stderr_buf,
            stderr_reader: Some(stderr_reader),
            next_id: 0,
            finished: false,
        }
    }

    fn stderr(&self) -> String {
        self.stderr_buf
            .lock()
            .expect("stderr mutex poisoned")
            .clone()
    }

    fn send_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin still open");
        stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.write_all(b"\n"))
            .and_then(|()| stdin.flush())
            .unwrap_or_else(|error| panic!("failed writing to child stdin: {error}"));
    }

    fn recv(&mut self, context: &str) -> Value {
        match self.responses.recv_timeout(TIMEOUT) {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => panic!("{context}: invalid stdout line: {error}"),
            Err(RecvTimeoutError::Timeout) => panic!(
                "{context}: timed out after {TIMEOUT:?} waiting for a JSON-RPC response\nstderr:\n{}",
                self.stderr()
            ),
            Err(RecvTimeoutError::Disconnected) => panic!(
                "{context}: child closed stdout without a response\nstderr:\n{}",
                self.stderr()
            ),
        }
    }

    fn call(&mut self, method: &str, params: Option<Value>) -> Value {
        let id = self.next_id + 1;
        self.next_id = id;
        let mut request = json!({"jsonrpc": "2.0", "id": id, "method": method});
        if let Some(params) = params {
            request
                .as_object_mut()
                .expect("request is an object")
                .insert("params".to_owned(), params);
        }
        self.send_line(&serde_json::to_string(&request).expect("serialize request"));
        let response = self.recv(method);
        assert_eq!(
            response.get("id"),
            Some(&json!(id)),
            "{method}: response id must echo the request id, got {response}"
        );
        response
    }

    /// Send a literally malformed line (to exercise the parse-error path).
    fn call_raw(&mut self, raw_line: &str, context: &str) -> Value {
        self.send_line(raw_line);
        self.recv(context)
    }

    fn wait_timeout(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            match self.child.try_wait().expect("try_wait child") {
                Some(status) => {
                    self.finished = true;
                    return status;
                }
                None if Instant::now() >= deadline => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    self.finished = true;
                    panic!(
                        "child did not exit within {timeout:?}\nstderr:\n{}",
                        self.stderr()
                    );
                }
                None => thread::sleep(Duration::from_millis(10)),
            }
        }
    }

    /// Close stdin, wait for a clean exit, and return
    /// `(status, every stdout line, stderr text)`.
    fn close_and_wait(mut self) -> (ExitStatus, Vec<String>, String) {
        drop(self.stdin.take());
        let status = self.wait_timeout(TIMEOUT);
        let raw = self
            .raw_stdout
            .take()
            .map(|handle| handle.join().expect("join stdout reader"))
            .unwrap_or_default();
        if let Some(handle) = self.stderr_reader.take() {
            let _ = handle.join();
        }
        (status, raw, self.stderr())
    }
}

impl Drop for JsonRpcChild {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.finished = true;
        }
    }
}

fn result_of(response: &Value) -> &Value {
    response
        .get("result")
        .unwrap_or_else(|| panic!("expected a success response, got {response}"))
}

fn error_of(response: &Value) -> &Value {
    response
        .get("error")
        .unwrap_or_else(|| panic!("expected an error response, got {response}"))
}

fn spawn_stdio(state: &Path, ext_dir: Option<&Path>) -> JsonRpcChild {
    let mut command = Command::new(BIN);
    command
        .arg("serve")
        .arg("--stdio")
        .arg("--state")
        .arg(state);
    if let Some(ext_dir) = ext_dir {
        command.arg("--ext-dir").arg(ext_dir);
    }
    JsonRpcChild::spawn(command)
}

fn process_turn_params(session: &str, turn: &str, text: &str) -> Value {
    json!({
        "session_id": session,
        "turn_id": turn,
        "executor": "process",
        "argv": ["printf", text],
    })
}

fn events_params(session: &str, turn: &str, since: Option<u64>) -> Value {
    let mut params = json!({"session_id": session, "turn_id": turn});
    if let Some(since) = since {
        params
            .as_object_mut()
            .expect("object")
            .insert("since".to_owned(), json!(since));
    }
    params
}

fn wait_for_events(
    child: &mut JsonRpcChild,
    session: &str,
    turn: &str,
    expected: usize,
) -> Vec<Value> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let response = child.call("turn.events", Some(events_params(session, turn, None)));
        let events = result_of(&response)["events"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if events.len() >= expected {
            return events;
        }
        if Instant::now() >= deadline {
            panic!(
                "turn {session}/{turn} only produced {} event(s): {events:?}\nstderr:\n{}",
                events.len(),
                child.stderr()
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Stable projection of an event list, excluding the per-boot `boot_id`.
fn event_tuples(events: &[Value]) -> Vec<(u64, String, String, String, String)> {
    events
        .iter()
        .map(|event| {
            (
                event["cursor"].as_u64().expect("numeric cursor"),
                event["event_type"].as_str().expect("event_type").to_owned(),
                event["session_id"].as_str().expect("session_id").to_owned(),
                event["turn_id"].as_str().expect("turn_id").to_owned(),
                event["payload_json"]
                    .as_str()
                    .expect("payload_json")
                    .to_owned(),
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Unix socket JSON-RPC client (daemon mode)
// ---------------------------------------------------------------------------

fn read_socket_auth(socket: &Path) -> (String, String) {
    let ident_path = socket
        .parent()
        .expect("socket parent")
        .join("identity.json");
    let ident: Value = serde_json::from_slice(&fs::read(&ident_path).unwrap_or_else(|e| {
        panic!("failed to read {}: {e}", ident_path.display())
    }))
    .expect("parse identity.json");
    let token = ident["token"].as_str().expect("identity.token").to_owned();
    let workspace_key = ident["workspaceKey"]
        .as_str()
        .expect("identity.workspaceKey")
        .to_owned();
    (token, workspace_key)
}

fn socket_call_raw(socket: &Path, request: Value) -> Value {
    let mut stream = UnixStream::connect(socket).unwrap_or_else(|error| {
        panic!(
            "failed to connect to daemon socket {}: {error}",
            socket.display()
        )
    });
    stream
        .set_read_timeout(Some(TIMEOUT))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(TIMEOUT))
        .expect("set write timeout");
    stream
        .write_all(
            serde_json::to_string(&request)
                .expect("serialize")
                .as_bytes(),
        )
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .unwrap_or_else(|error| panic!("failed writing to daemon socket: {error}"));

    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .unwrap_or_else(|error| panic!("failed reading response: {error}"));
    assert!(!line.trim().is_empty(), "daemon returned an empty response");
    validate_jsonrpc_line(&line).unwrap_or_else(|error| panic!("daemon socket: {error}"))
}

fn socket_call(socket: &Path, method: &str, params: Option<Value>, id: u64) -> Value {
    let (token, workspace_key) = read_socket_auth(socket);
    let mut request = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "token": token,
        "workspaceKey": workspace_key,
    });
    if let Some(params) = params {
        request
            .as_object_mut()
            .expect("request object")
            .insert("params".to_owned(), params);
    }
    let response = socket_call_raw(socket, request);
    assert_eq!(
        response.get("id"),
        Some(&json!(id)),
        "{method}: socket response id mismatch: {response}"
    );
    response
}

fn wait_for_socket_events(socket: &Path, session: &str, turn: &str, expected: usize) -> Vec<Value> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut id = 0u64;
    loop {
        id += 1;
        let response = socket_call(
            socket,
            "turn.events",
            Some(events_params(session, turn, None)),
            id,
        );
        let events = result_of(&response)["events"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if events.len() >= expected {
            return events;
        }
        if Instant::now() >= deadline {
            panic!("daemon turn {session}/{turn} did not complete: {events:?}");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

// ---------------------------------------------------------------------------
// Daemon child guard
// ---------------------------------------------------------------------------

struct DaemonChild {
    child: Child,
    pid: u32,
    stderr_buf: Arc<Mutex<String>>,
    stderr_reader: Option<JoinHandle<()>>,
    finished: bool,
}

impl DaemonChild {
    fn start(state: &Path) -> Self {
        let mut child = Command::new(BIN)
            .arg("daemon")
            .arg("start")
            .arg("--state")
            .arg(state)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn daemon start");
        let pid = child.id();
        let stderr = child.stderr.take().expect("daemon stderr");
        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&stderr_buf);
        let stderr_reader = thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                let mut guard = sink.lock().expect("daemon stderr mutex");
                guard.push_str(&line);
                guard.push('\n');
            }
        });
        Self {
            child,
            pid,
            stderr_buf,
            stderr_reader: Some(stderr_reader),
            finished: false,
        }
    }

    fn stderr(&self) -> String {
        self.stderr_buf.lock().expect("daemon stderr mutex").clone()
    }

    /// Block until the daemon has bound its socket (or fail fast if it exited).
    fn wait_ready(&mut self, socket: &Path) {
        let deadline = Instant::now() + Duration::from_secs(15);
        let ident_path = socket
            .parent()
            .expect("socket parent")
            .join("identity.json");
        loop {
            if socket.exists()
                && ident_path.exists()
                && let Ok(stream) = UnixStream::connect(socket)
            {
                drop(stream);
                return;
            }
            if let Some(status) = self.child.try_wait().expect("try_wait daemon") {
                self.finished = true;
                panic!(
                    "daemon exited before becoming ready: {status}\nstderr:\n{}",
                    self.stderr()
                );
            }
            assert!(
                Instant::now() < deadline,
                "daemon never became ready at {}\nstderr:\n{}",
                socket.display(),
                self.stderr()
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_exit(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            match self.child.try_wait().expect("try_wait daemon") {
                Some(status) => {
                    self.finished = true;
                    if let Some(handle) = self.stderr_reader.take() {
                        let _ = handle.join();
                    }
                    return status;
                }
                None if Instant::now() >= deadline => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    self.finished = true;
                    panic!(
                        "daemon did not exit within {timeout:?}\nstderr:\n{}",
                        self.stderr()
                    );
                }
                None => thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}

impl Drop for DaemonChild {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.finished = true;
        }
    }
}

// ---------------------------------------------------------------------------
// 1. stdio transport
// ---------------------------------------------------------------------------

#[test]
fn stdio_ping_turn_run_and_cursor_replay() {
    let temp = TempDir::new().expect("temp dir");
    let state = temp.path().join("state");
    let state_arg = state.to_string_lossy().into_owned();
    let mut child = spawn_stdio(&state, None);

    // --- runtime.ping / runtime.status -----------------------------------
    let ping = child.call("runtime.ping", None);
    let boot_id = result_of(&ping)["boot_id"]
        .as_str()
        .expect("boot_id string")
        .to_owned();
    assert_eq!(result_of(&ping)["ok"], json!(true));

    let status = child.call("runtime.status", None);
    let status = result_of(&status);
    assert_eq!(status["ok"], json!(true));
    assert_eq!(status["boot_id"], json!(boot_id));
    assert_eq!(status["shutting_down"], json!(false));
    assert_same_path(&status["state_dir"], &state, "runtime.status state_dir");

    // --- process executor turn -------------------------------------------
    let run = child.call(
        "turn.run",
        Some(process_turn_params(
            "stdio-session",
            "stdio-turn",
            "stdio-hello",
        )),
    );
    let run = result_of(&run);
    assert_eq!(run["turn_id"], json!("stdio-turn"));
    assert_eq!(run["session_id"], json!("stdio-session"));
    assert_eq!(run["status"], json!("queued"));

    let events = wait_for_events(&mut child, "stdio-session", "stdio-turn", 2);
    assert_eq!(
        event_tuples(&events)
            .iter()
            .map(|tuple| (tuple.1.as_str(), tuple.0))
            .collect::<Vec<_>>(),
        vec![("accepted", 1), ("completed", 2)]
    );
    // Every event carries the same boot id as runtime.ping.
    assert!(
        events
            .iter()
            .all(|event| event["boot_id"] == json!(boot_id))
    );
    let accepted_payload: Value =
        serde_json::from_str(events[0]["payload_json"].as_str().unwrap()).expect("payload JSON");
    assert_eq!(accepted_payload, json!({"executor": "process"}));
    let completed_payload: Value =
        serde_json::from_str(events[1]["payload_json"].as_str().unwrap()).expect("payload JSON");
    assert_eq!(completed_payload["status"], json!(0));
    assert_eq!(completed_payload["stdout"], json!("stdio-hello"));
    assert_eq!(completed_payload["stderr"], json!(""));

    // Cursor replay is strictly exclusive.
    let replay = child.call(
        "turn.events",
        Some(events_params("stdio-session", "stdio-turn", Some(1))),
    );
    let replay = result_of(&replay)["events"].as_array().cloned().unwrap();
    assert_eq!(replay.len(), 1);
    assert_eq!(replay[0]["event_type"], json!("completed"));
    assert_eq!(replay[0]["cursor"], json!(2));

    let exhausted = child.call(
        "turn.events",
        Some(events_params("stdio-session", "stdio-turn", Some(2))),
    );
    assert_eq!(result_of(&exhausted)["events"], json!([]));

    // --- echo executor ----------------------------------------------------
    let echo = child.call(
        "turn.run",
        Some(json!({
            "session_id": "stdio-session",
            "turn_id": "stdio-echo",
            "executor": "echo",
            "input": {"prompt": "ping"},
        })),
    );
    assert_eq!(result_of(&echo)["turn_id"], json!("stdio-echo"));
    let echo_events = wait_for_events(&mut child, "stdio-session", "stdio-echo", 2);
    let echo_completed: Value =
        serde_json::from_str(echo_events[1]["payload_json"].as_str().unwrap()).unwrap();
    assert_eq!(echo_completed, json!({"output": {"prompt": "ping"}}));

    // --- error framing is JSON-RPC, never a panic ------------------------
    let parse_error = child.call_raw("this is not json", "malformed request");
    let parse_error = error_of(&parse_error);
    assert_eq!(parse_error["code"], json!(-32700));

    let unknown = child.call("runtime.no_such_method", None);
    assert_eq!(error_of(&unknown)["code"], json!(-32601));

    let missing_param = child.call("turn.events", Some(json!({"session_id": "s"})));
    assert_eq!(error_of(&missing_param)["code"], json!(-32602));

    let bad_version = child.call_raw(
        r#"{"jsonrpc":"1.0","id":99,"method":"runtime.ping"}"#,
        "bad version",
    );
    assert_eq!(bad_version["id"], json!(99));
    assert_eq!(error_of(&bad_version)["code"], json!(-32600));

    // --- clean EOF shutdown ----------------------------------------------
    let (status, raw_lines, stderr) = child.close_and_wait();
    assert!(
        status.success(),
        "serve --stdio must exit 0 on EOF, got {status}"
    );
    assert_no_panic(&stderr, "serve --stdio");
    assert!(
        !raw_lines.is_empty(),
        "expected JSON-RPC responses on stdout"
    );
    for (index, line) in raw_lines.iter().enumerate() {
        validate_jsonrpc_line(line)
            .unwrap_or_else(|error| panic!("stdout line {index} is not valid JSON-RPC: {error}"));
    }
    assert_no_orphans(&state_arg);
}

#[test]
fn stdio_runtime_shutdown_completes_gracefully() {
    let temp = TempDir::new().expect("temp dir");
    let state = temp.path().join("state");
    let state_arg = state.to_string_lossy().into_owned();
    let mut child = spawn_stdio(&state, None);

    let shutdown = child.call("runtime.shutdown", None);
    assert_eq!(result_of(&shutdown), &json!({"ok": true}));

    // The server breaks its read loop after replying; stdin stays open here.
    let (status, raw_lines, stderr) = child.close_and_wait();
    assert!(
        status.success(),
        "runtime.shutdown must exit 0, got {status}"
    );
    assert_no_panic(&stderr, "runtime.shutdown");
    for line in &raw_lines {
        validate_jsonrpc_line(line).expect("valid JSON-RPC on stdout");
    }
    assert_no_orphans(&state_arg);
}

// ---------------------------------------------------------------------------
// 2. daemon transport
// ---------------------------------------------------------------------------

#[test]
fn daemon_start_status_rpc_and_stop() {
    let temp = TempDir::new().expect("temp dir");
    let daemon_state = temp.path().join("daemon-state");
    let daemon_state_arg = daemon_state.to_string_lossy().into_owned();
    let socket = daemon_state.join("runtime/daemon.sock");
    let socket_arg = socket.to_string_lossy().into_owned();

    let mut daemon = DaemonChild::start(&daemon_state);
    daemon.wait_ready(&socket);

    // --- daemon status ----------------------------------------------------
    let status_output = run_cli(&[
        "daemon".to_owned(),
        "status".to_owned(),
        "--state".to_owned(),
        daemon_state_arg.clone(),
    ]);
    let status = parse_single_json_stdout(&status_output, "daemon status");
    let identity = &status["identity"];
    assert_eq!(identity["schemaVersion"], json!(2));
    assert_eq!(identity["workspaceKey"], json!("default"));
    assert_eq!(identity["pid"], json!(daemon.pid));
    assert_same_path(
        &identity["socketPath"],
        &socket,
        "daemon status identity.socketPath",
    );
    assert_same_path(
        &identity["stateDir"],
        &daemon_state,
        "daemon status identity.stateDir",
    );
    assert_eq!(identity["socketPath"], json!(socket_arg));
    let token = identity["token"].as_str().expect("token").to_owned();
    assert_eq!(token.len(), 64);
    assert!(!identity["runtimeVersion"].as_str().unwrap_or("").is_empty());
    assert!(!identity["runtimeBuild"].as_str().unwrap_or("").is_empty());
    let boot_id = identity["bootId"].as_str().expect("bootId").to_owned();
    assert_eq!(status["response"]["jsonrpc"], json!("2.0"));
    assert_eq!(status["response"]["id"], json!("status"));
    assert_eq!(status["response"]["result"]["ok"], json!(true));
    assert_eq!(status["response"]["result"]["boot_id"], json!(boot_id));

    // identity.json on disk agrees with the status output and has 0700/0600 permissions.
    let runtime_dir = daemon_state.join("runtime");
    let identity_path = runtime_dir.join("identity.json");
    assert_eq!(fs::metadata(&runtime_dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&identity_path).unwrap().permissions().mode() & 0o777, 0o600);
    let identity_on_disk: Value =
        serde_json::from_slice(&fs::read(&identity_path).unwrap()).expect("identity.json");
    assert_eq!(identity_on_disk["schemaVersion"], json!(2));
    assert_eq!(identity_on_disk["pid"], json!(daemon.pid));
    assert_eq!(identity_on_disk["bootId"], json!(boot_id));

    // --- Auth enforcement: wrong token (-32001) & wrong workspaceKey (-32002) ---
    let unauth = socket_call_raw(
        &socket,
        json!({"jsonrpc": "2.0", "id": 900, "method": "runtime.ping"}),
    );
    assert_eq!(unauth["error"]["code"], json!(-32001));
    let wrong_ws = socket_call_raw(
        &socket,
        json!({
            "jsonrpc": "2.0",
            "id": 901,
            "method": "runtime.ping",
            "token": token,
            "workspaceKey": "other-workspace",
        }),
    );
    assert_eq!(wrong_ws["error"]["code"], json!(-32002));

    // --- JSON-RPC over the Unix socket ------------------------------------
    let ping = socket_call(&socket, "runtime.ping", None, 1);
    assert_eq!(result_of(&ping)["ok"], json!(true));
    assert_eq!(result_of(&ping)["boot_id"], json!(boot_id));

    // --- turn.adopt / turn.list / turn.drain ------------------------------
    let adopt_a = socket_call(
        &socket,
        "turn.adopt",
        Some(json!({"turn_id": "adopt-t1", "owner_id": "host-a", "ttl_ms": 60_000})),
        902,
    );
    assert_eq!(result_of(&adopt_a)["adopted"], json!(true));
    let adopt_b = socket_call(
        &socket,
        "turn.adopt",
        Some(json!({"turn_id": "adopt-t1", "owner_id": "host-b", "ttl_ms": 60_000})),
        903,
    );
    assert_eq!(result_of(&adopt_b)["adopted"], json!(false));
    assert_eq!(result_of(&adopt_b)["owner_id"], json!("host-a"));
    let drain_idle = socket_call(&socket, "turn.drain", Some(json!({"timeout_ms": 500})), 904);
    assert_eq!(result_of(&drain_idle)["drained"], json!(true));
    let list_res = socket_call(&socket, "turn.list", Some(json!({})), 905);
    assert!(result_of(&list_res)["turns"].is_array());

    let daemon_run = socket_call(
        &socket,
        "turn.run",
        Some(process_turn_params(
            "shared-session",
            "shared-turn",
            "daemon-consistency",
        )),
        2,
    );
    assert_eq!(result_of(&daemon_run)["turn_id"], json!("shared-turn"));
    assert_eq!(result_of(&daemon_run)["status"], json!("queued"));
    assert_eq!(
        result_of(&daemon_run)["session_id"],
        json!("shared-session")
    );

    let daemon_events = wait_for_socket_events(&socket, "shared-session", "shared-turn", 2);
    assert_eq!(daemon_events.len(), 2);
    assert!(
        daemon_events
            .iter()
            .all(|event| event["boot_id"] == json!(boot_id))
    );
    assert_eq!(
        daemon_events
            .iter()
            .map(|event| (
                event["event_type"].as_str().unwrap(),
                event["cursor"].as_u64().unwrap()
            ))
            .collect::<Vec<_>>(),
        vec![("accepted", 1), ("completed", 2)]
    );

    // --- the same turn through `serve --stdio` must agree ------------------
    let stdio_state = temp.path().join("stdio-state");
    let stdio_state_arg = stdio_state.to_string_lossy().into_owned();
    let mut stdio = spawn_stdio(&stdio_state, None);
    let stdio_run = stdio.call(
        "turn.run",
        Some(process_turn_params(
            "shared-session",
            "shared-turn",
            "daemon-consistency",
        )),
    );
    assert_eq!(
        result_of(&stdio_run),
        result_of(&daemon_run),
        "stdio and daemon must return the same turn.run result shape"
    );
    let stdio_events = wait_for_events(&mut stdio, "shared-session", "shared-turn", 2);
    assert_eq!(
        event_tuples(&daemon_events),
        event_tuples(&stdio_events),
        "stdio and daemon must expose identical cursor/event streams for the same turn"
    );
    // Different processes => different boot fencing ids.
    let stdio_boot = stdio_events[0]["boot_id"].as_str().unwrap().to_owned();
    assert_ne!(stdio_boot, boot_id);

    let (stdio_status, stdio_lines, stdio_stderr) = stdio.close_and_wait();
    assert!(stdio_status.success(), "stdio child must exit 0");
    assert_no_panic(&stdio_stderr, "serve --stdio");
    for line in &stdio_lines {
        validate_jsonrpc_line(line).expect("valid JSON-RPC on stdio stdout");
    }
    assert_no_orphans(&stdio_state_arg);

    // --- daemon stop -------------------------------------------------------
    let stop_output = run_cli(&[
        "daemon".to_owned(),
        "stop".to_owned(),
        "--state".to_owned(),
        daemon_state_arg.clone(),
    ]);
    let stop = parse_single_json_stdout(&stop_output, "daemon stop");
    assert_eq!(stop["jsonrpc"], json!("2.0"));
    assert_eq!(stop["result"], json!({"ok": true}));

    let exit = daemon.wait_exit(Duration::from_secs(15));
    assert!(
        exit.success(),
        "daemon must exit cleanly after runtime.shutdown, got {exit}\nstderr:\n{}",
        daemon.stderr()
    );
    assert_no_panic(&daemon.stderr(), "daemon start");

    // No leftover process or listening socket.
    assert!(
        !pid_is_alive(daemon.pid),
        "daemon pid {} is still alive",
        daemon.pid
    );
    assert_no_orphans(&daemon_state_arg);
    assert!(
        UnixStream::connect(&socket).is_err(),
        "daemon socket at {} still accepts connections after stop",
        socket.display()
    );

    // `daemon status` after shutdown fails cleanly (structured CLI error, no panic).
    let after_stop = run_cli(&[
        "daemon".to_owned(),
        "status".to_owned(),
        "--state".to_owned(),
        daemon_state_arg.clone(),
    ]);
    assert!(
        !after_stop.status.success(),
        "daemon status must fail once the daemon is stopped"
    );
    let stderr = stderr_text(&after_stop);
    assert!(
        stderr.contains("woohaa3-cli:"),
        "expected a clean CLI error, got:\n{stderr}"
    );
    assert_no_panic(&stderr, "daemon status after stop");
}

// ---------------------------------------------------------------------------
// 3. provider discovery + reference provider generation
// ---------------------------------------------------------------------------

#[test]
fn provider_scan_and_mock_media_generation() {
    let examples = examples_dir();
    let mock = examples.join("mock-provider");
    assert!(mock.join("provider-plugin.mjs").is_file());

    let temp = TempDir::new().expect("temp dir");

    // --- `provider list` discovers the reference plugin -------------------
    let list_output = run_cli_in(
        temp.path(),
        &[
            "provider".to_owned(),
            "--ext-dir".to_owned(),
            examples.to_string_lossy().into_owned(),
            "list".to_owned(),
        ],
    );
    let list = parse_single_json_stdout(&list_output, "provider list");
    assert_no_panic(&stderr_text(&list_output), "provider list");
    let providers = list["providers"].as_array().expect("providers array");
    let descriptor = providers
        .iter()
        .find(|provider| provider["extension_id"] == json!("mock-provider"))
        .unwrap_or_else(|| panic!("mock-provider was not discovered: {list}"));
    assert_eq!(descriptor["version"], json!("0.1.0"));
    assert_eq!(descriptor["runtime"], json!("Node"));
    assert_eq!(descriptor["config_prefix"], json!("providers.mock"));
    assert_same_path(
        &descriptor["entry"],
        &mock.join("provider-plugin.mjs"),
        "provider list entry",
    );
    let revision = descriptor["revision"].as_str().expect("revision");
    assert_eq!(revision.len(), 64, "revision must be a SHA-256 hex digest");
    assert!(
        revision.chars().all(|c| c.is_ascii_hexdigit()),
        "revision must be hex: {revision}"
    );

    let list_after_action = run_cli_in(
        temp.path(),
        &[
            "provider".to_owned(),
            "list".to_owned(),
            "--ext-dir".to_owned(),
            examples.to_string_lossy().into_owned(),
        ],
    );
    assert_eq!(
        parse_single_json_stdout(&list_after_action, "provider list after action"),
        list
    );
    // `revision` is the SHA-256 of the resolved entry file.
    let entry_bytes = fs::read(mock.join("provider-plugin.mjs")).expect("read plugin entry");
    assert_eq!(
        revision,
        sha256_hex(&entry_bytes),
        "provider list revision must hash the plugin entry"
    );

    // --- `media catalog` (direct CLI) mirrors provider.catalog ------------
    let state = temp.path().join("state");
    let catalog_output = run_cli(&[
        "media".to_owned(),
        "--ext-dir".to_owned(),
        examples.to_string_lossy().into_owned(),
        "--state".to_owned(),
        state.to_string_lossy().into_owned(),
        "catalog".to_owned(),
        "mock-provider".to_owned(),
        r#"{"allowAnonymous":true}"#.to_owned(),
    ]);
    let direct_catalog = parse_single_json_stdout(&catalog_output, "media catalog");
    assert_no_panic(&stderr_text(&catalog_output), "media catalog");
    assert_eq!(direct_catalog["provider"], json!("mock-provider"));
    assert_eq!(
        direct_catalog["available_models"],
        json!(["mock-image-v1", "mock-video-v1"])
    );

    // --- provider.* over `serve --stdio` ----------------------------------
    let mut cli = spawn_stdio(&state, Some(&examples));

    let catalog = cli.call(
        "provider.catalog",
        Some(json!({
            "provider": "mock-provider",
            "config": {"allowAnonymous": true},
        })),
    );
    let catalog = result_of(&catalog);
    assert_eq!(catalog, &direct_catalog);
    assert!(
        catalog["models"]
            .as_array()
            .unwrap()
            .iter()
            .all(|model| model["available"] == json!(true))
    );

    let anonymous = cli.call(
        "provider.catalog",
        Some(json!({"provider": "mock-provider", "config": {}})),
    );
    let anonymous = result_of(&anonymous);
    assert!(
        anonymous["models"]
            .as_array()
            .unwrap()
            .iter()
            .all(|model| model["available"] == json!(false)),
        "models must be unavailable without an apiKey or allowAnonymous"
    );

    // `provider.reload` re-scans the same root and reports the same descriptor.
    let reload = cli.call("provider.reload", None);
    let reloaded = result_of(&reload)["providers"]
        .as_array()
        .expect("providers array")
        .clone();
    assert_eq!(reloaded, providers.clone());

    // Unknown provider ids fail with a structured error naming the provider.
    let unknown = cli.call(
        "provider.manifest",
        Some(json!({"provider": "does-not-exist"})),
    );
    let unknown_error = error_of(&unknown);
    assert!(
        unknown_error["message"]
            .as_str()
            .unwrap_or("")
            .contains("does-not-exist"),
        "unexpected error: {unknown_error}"
    );

    let manifest_response = cli.call(
        "provider.manifest",
        Some(json!({"provider": "mock-provider"})),
    );
    let manifest = result_of(&manifest_response);
    assert_eq!(manifest["protocol"], json!("woohaa3-provider-v1"));
    assert_eq!(manifest["name"], json!("mock-provider"));
    assert_eq!(manifest["version"], json!("0.1.0"));
    assert_eq!(manifest["models"].as_array().unwrap().len(), 2);
    assert!(manifest["config_schema"].is_object());

    let submit_response = cli.call(
        "provider.submit",
        Some(json!({
            "provider": "mock-provider",
            "request": {
                "model": "mock-image-v1",
                "kind": "generation",
                "input": {"prompt": "a tiny pixel"},
            },
        })),
    );
    let submitted = result_of(&submit_response);
    let turn_id = submitted["turn_id"].as_str().expect("turn_id").to_owned();
    assert_eq!(submitted["status"], json!("queued"));
    let status_response = cli.call(
        "provider.status",
        Some(json!({"provider": "mock-provider", "operation": turn_id})),
    );
    let status = result_of(&status_response);
    assert_eq!(status["status"], json!("running"));
    let status_response = cli.call(
        "provider.status",
        Some(json!({"provider": "mock-provider", "operation": turn_id})),
    );
    let status = result_of(&status_response);
    assert_eq!(status["status"], json!("succeeded"));
    verify_png_artifact(&status["artifacts"][0], "CLI provider.status");

    let (status, raw_lines, stderr) = cli.close_and_wait();
    assert!(status.success(), "serve --stdio must exit 0, got {status}");
    assert_no_panic(&stderr, "provider serve --stdio");
    for line in &raw_lines {
        validate_jsonrpc_line(line).expect("valid JSON-RPC on provider stdio stdout");
    }
    assert_no_orphans(&state.to_string_lossy());
    // --- `media generate` and persisted `media status` ---------------------
    let generate_state = temp.path().join("generate-state");
    let generate_output = run_cli(&[
        "media".to_owned(),
        "--ext-dir".to_owned(),
        examples.to_string_lossy().into_owned(),
        "--state".to_owned(),
        generate_state.to_string_lossy().into_owned(),
        "generate".to_owned(),
        "mock-provider".to_owned(),
        "mock-image-v1".to_owned(),
        r#"{"prompt":"a tiny pixel"}"#.to_owned(),
    ]);
    assert_no_panic(&stderr_text(&generate_output), "media generate");
    assert!(
        generate_output.status.success(),
        "media generate failed: {}",
        stderr_text(&generate_output)
    );
    let generated = parse_single_json_stdout(&generate_output, "media generate");
    let job_id = generated["job_id"].as_str().expect("media job id");
    let status_output = run_cli(&[
        "media".to_owned(),
        "status".to_owned(),
        job_id.to_owned(),
        "--ext-dir".to_owned(),
        examples.to_string_lossy().into_owned(),
        "--state".to_owned(),
        generate_state.to_string_lossy().into_owned(),
    ]);
    assert!(
        status_output.status.success(),
        "media status failed: {}",
        stderr_text(&status_output)
    );
    let persisted = parse_single_json_stdout(&status_output, "media status");
    assert_eq!(persisted["job_id"], json!(job_id));
    assert!(persisted["artifact_path"].is_null());
    assert!(persisted["error_json"].is_null());
    assert_no_orphans(&generate_state.to_string_lossy());
}

fn verify_png_artifact(artifact: &Value, context: &str) {
    assert_eq!(artifact["media_type"], json!("image/png"), "{context}");
    let path = artifact["path"]
        .as_str()
        .unwrap_or_else(|| panic!("{context}: artifact path missing: {artifact}"));
    let path = Path::new(path);
    assert!(
        path.is_file(),
        "{context}: artifact {} is missing",
        path.display()
    );

    let bytes = fs::read(path).expect("read artifact");
    assert_eq!(
        artifact["size"].as_u64().expect("size"),
        bytes.len() as u64,
        "{context}: declared size must match bytes on disk"
    );
    assert_eq!(
        &bytes[..8],
        &[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
        "{context}: artifact is not a PNG"
    );
    let digest = sha256_hex(&bytes);
    assert_eq!(artifact["checksum"], json!(digest), "{context}: checksum");
    // Bytes must never travel inline in JSON-RPC.
    assert!(
        artifact.get("bytes").is_none() && artifact.get("data").is_none(),
        "{context}: artifact must be a file reference, not inline bytes"
    );
    assert!(
        serde_json::to_string(artifact).unwrap().len() < 4096,
        "{context}: artifact reference is suspiciously large"
    );
}

#[test]
fn mock_provider_reference_protocol_generates_png_with_matching_checksum() {
    let examples = examples_dir();
    let plugin = examples.join("mock-provider").join("provider-plugin.mjs");
    assert!(plugin.is_file(), "missing {}", plugin.display());

    let temp = TempDir::new().expect("temp dir");
    let staging = temp.path().join("staging");
    fs::create_dir_all(&staging).expect("create staging dir");

    assert!(
        Command::new("node")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false),
        "the reference mock provider needs `node` on PATH"
    );

    let mut command = Command::new("node");
    command.arg(&plugin);
    let mut plugin = JsonRpcChild::spawn(command);

    // --- provider.manifest ------------------------------------------------
    let manifest = plugin.call("provider.manifest", None);
    let manifest = result_of(&manifest);
    assert_eq!(manifest["protocol"], json!("woohaa3-provider-v1"));
    assert_eq!(manifest["name"], json!("mock-provider"));
    assert_eq!(manifest["version"], json!("0.1.0"));
    assert_eq!(
        manifest["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|model| model["id"].clone())
            .collect::<Vec<_>>(),
        vec![json!("mock-image-v1"), json!("mock-video-v1")]
    );
    assert_eq!(
        manifest["config_schema"]["properties"]["apiKey"]["type"],
        json!("string")
    );

    // --- provider.catalog availability follows config ---------------------
    let anonymous = plugin.call("provider.catalog", Some(json!({"config": {}})));
    let anonymous = result_of(&anonymous);
    assert!(
        anonymous["models"]
            .as_array()
            .unwrap()
            .iter()
            .all(|model| model["available"] == json!(false))
    );

    let keyed = plugin.call(
        "provider.catalog",
        Some(json!({"config": {"apiKey": "sk-mock"}})),
    );
    let keyed = result_of(&keyed);
    assert_eq!(
        keyed["available_models"],
        json!(["mock-image-v1", "mock-video-v1"])
    );
    assert!(
        keyed["models"]
            .as_array()
            .unwrap()
            .iter()
            .all(|model| model["available"] == json!(true))
    );

    // --- provider.submit is deterministic & idempotent --------------------
    let submit_params = json!({
        "config": {},
        "request": {
            "model": "mock-image-v1",
            "kind": "generation",
            "input": {"prompt": "a tiny red pixel"},
            "turn_id": "e2e-image-turn",
            "idempotency_key": "e2e-image-idem",
        },
    });
    let submitted = plugin.call("provider.submit", Some(submit_params.clone()));
    let submitted = result_of(&submitted);
    assert_eq!(submitted["turn_id"], json!("e2e-image-turn"));
    assert_eq!(submitted["status"], json!("queued"));
    let replay = plugin.call("provider.submit", Some(submit_params));
    assert_eq!(
        result_of(&replay),
        submitted,
        "re-submitting the same payload must reuse the deterministic operation"
    );

    // --- provider.status: poll 1 running, poll 2 succeeded ----------------
    let first = plugin.call(
        "provider.status",
        Some(json!({"operation": "e2e-image-turn", "staging_dir": staging})),
    );
    let first = result_of(&first);
    assert_eq!(first["status"], json!("running"));
    assert_eq!(first["progress"], json!(50));

    let second = plugin.call(
        "provider.status",
        Some(json!({"operation": "e2e-image-turn", "staging_dir": staging})),
    );
    let second = result_of(&second);
    assert_eq!(second["status"], json!("succeeded"));
    assert_eq!(second["progress"], json!(100));
    let artifacts = second["artifacts"].as_array().expect("artifacts");
    assert_eq!(artifacts.len(), 1, "expected exactly one generated PNG");
    verify_png_artifact(&artifacts[0], "mock-provider provider.status");
    let artifact_path = PathBuf::from(artifacts[0]["path"].as_str().unwrap());
    assert_eq!(artifact_path.parent(), Some(staging.as_path()));
    assert_eq!(artifact_path.extension(), Some(OsStr::new("png")));

    // --- clean shutdown, diagnostics on stderr, protocol-clean stdout -----
    let (status, raw_lines, stderr) = plugin.close_and_wait();
    assert!(status.success(), "plugin must exit 0 on EOF, got {status}");
    assert_no_panic(&stderr, "mock-provider plugin");
    assert!(
        stderr.contains("[mock-provider]"),
        "expected diagnostics on stderr, got:\n{stderr}"
    );
    for line in &raw_lines {
        validate_jsonrpc_line(line).expect("plugin stdout must be JSON-RPC only");
    }
}

// ---------------------------------------------------------------------------
// 4. workspace.prepare
// ---------------------------------------------------------------------------

#[test]
fn workspace_prepare_via_rpc() {
    let temp = TempDir::new().expect("temp dir");
    let state = temp.path().join("state");
    let state_arg = state.to_string_lossy().into_owned();
    let mut child = spawn_stdio(&state, None);

    let spec = json!({
        "owner": "acct_e2e",
        "canvas_id": "cv_e2e",
        "run_key": "run-e2e",
        "request_id": "req-e2e",
        "generation": 7,
        "prepared_hash": "sha256:e2e-prepared-hash",
        "tool_scope": ["canvas.read", "canvas.write:drafts"],
        "role": "worker",
        "turn_socket": "/tmp/woohaa3-e2e-turn.sock",
    });
    let response = child.call("workspace.prepare", Some(spec.clone()));
    let manifest = result_of(&response).clone();
    assert_eq!(manifest["owner"], json!("acct_e2e"));
    assert_eq!(manifest["canvas_id"], json!("cv_e2e"));
    assert_eq!(manifest["run_key"], json!("run-e2e"));
    assert_eq!(manifest["request_id"], json!("req-e2e"));
    assert_eq!(manifest["generation"], json!(7));
    assert_eq!(manifest["prepared_hash"], json!("sha256:e2e-prepared-hash"));
    assert_eq!(
        manifest["tool_scope"],
        json!(["canvas.read", "canvas.write:drafts"])
    );
    assert_eq!(manifest["role"], json!("worker"));
    assert_eq!(manifest["schema_version"], json!(1));
    assert!(!manifest["cli_version"].as_str().unwrap_or("").is_empty());

    let canvas_root = state.join("workspace/acct_e2e/cv_e2e");
    let agents_md = canvas_root.join("AGENTS.md");
    let manifest_path = canvas_root.join(".woohaa3/manifest.json");
    let canvas_md = canvas_root.join(".woohaa3/canvas.md");
    let canvas_bin = canvas_root.join(".woohaa3/bin/woohaa3-canvas");

    for path in [&agents_md, &manifest_path, &canvas_md, &canvas_bin] {
        assert!(
            path.is_file(),
            "workspace.prepare must create {}",
            path.display()
        );
    }

    // manifest.json on disk is byte-for-byte the RPC result.
    let on_disk: Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest")).expect("json");
    assert_eq!(on_disk, manifest);

    // AGENTS.md is a real rendered guidance document.
    let agents = fs::read_to_string(&agents_md).expect("read AGENTS.md");
    assert!(agents.contains("Discovery is not authorization"));
    assert!(agents.contains("`acct_e2e`"));
    assert!(agents.contains("sha256:e2e-prepared-hash"));
    assert!(agents.contains("canvas.read"));

    // The canvas bridge is an executable shell wrapper.
    let mode = fs::metadata(&canvas_bin)
        .expect("stat canvas bin")
        .permissions()
        .mode();
    assert_ne!(
        mode & 0o111,
        0,
        "woohaa3-canvas must be executable (mode {mode:o})"
    );
    let wrapper = fs::read_to_string(&canvas_bin).expect("read canvas wrapper");
    assert!(wrapper.starts_with("#!/bin/sh\n"));
    assert!(wrapper.contains("exec woohaa3-cli canvas \"$@\""));
    assert!(wrapper.contains("WOOHAA3_PREPARED_HASH='sha256:e2e-prepared-hash'"));

    // Run directories exist.
    assert!(canvas_root.join("runs/run-e2e/drafts").is_dir());
    assert!(canvas_root.join("runs/run-e2e/media-staging").is_dir());
    assert!(canvas_root.join("shared").is_dir());

    // Idempotent prepare: same frozen fields => manifest is reused unchanged.
    let replay = child.call("workspace.prepare", Some(spec));
    assert_eq!(result_of(&replay), &manifest);

    // Diverging frozen field => structured JSON-RPC error, manifest untouched.
    let mut conflicting = json!({
        "owner": "acct_e2e",
        "canvas_id": "cv_e2e",
        "run_key": "run-e2e",
        "request_id": "req-e2e",
        "generation": 7,
        "prepared_hash": "sha256:different-hash",
        "tool_scope": ["canvas.read", "canvas.write:drafts"],
    });
    conflicting["role"] = json!("planner");
    let conflict = child.call("workspace.prepare", Some(conflicting));
    let error = error_of(&conflict);
    assert_eq!(error["code"], json!(-32603));
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("frozen manifest mismatch"),
        "unexpected error: {error}"
    );
    let after_conflict: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    assert_eq!(
        after_conflict, manifest,
        "failed prepare must not rewrite the manifest"
    );

    // Invalid path segment => clean JSON-RPC failure (workspace validation is
    // surfaced as an internal error), never a panic.
    let invalid = child.call(
        "workspace.prepare",
        Some(json!({
            "owner": "../escape",
            "canvas_id": "cv",
            "run_key": "run",
            "request_id": "req",
            "generation": 1,
            "prepared_hash": "hash",
        })),
    );
    let invalid_error = error_of(&invalid);
    assert!(
        invalid_error["message"]
            .as_str()
            .unwrap_or("")
            .contains("invalid path segment"),
        "unexpected error: {invalid_error}"
    );

    // Malformed params (not even deserializable) => invalid params.
    let malformed = child.call(
        "workspace.prepare",
        Some(json!({
            "owner": "acct_e2e",
            "canvas_id": "cv_other",
            "run_key": "run",
            "request_id": "req",
            "prepared_hash": "hash",
        })),
    );
    assert_eq!(error_of(&malformed)["code"], json!(-32602));
    assert!(
        error_of(&malformed)["message"]
            .as_str()
            .unwrap_or("")
            .contains("generation"),
        "unexpected error: {}",
        error_of(&malformed)
    );

    let (status, raw_lines, stderr) = child.close_and_wait();
    assert!(status.success(), "serve --stdio must exit 0, got {status}");
    assert_no_panic(&stderr, "workspace.prepare session");
    for line in &raw_lines {
        validate_jsonrpc_line(line).expect("valid JSON-RPC on stdout");
    }
    assert_no_orphans(&state_arg);
}

// ---------------------------------------------------------------------------
// 5. canvas offline behavior
// ---------------------------------------------------------------------------

fn run_canvas(dir: &Path, args: &[&str], manifest: Option<&Path>) -> Output {
    let mut command = Command::new(BIN);
    command.arg("canvas").args(args).current_dir(dir);
    match manifest {
        Some(path) => {
            command.env("WOOHAA3_CANVAS_MANIFEST", path);
        }
        None => {
            command.env_remove("WOOHAA3_CANVAS_MANIFEST");
        }
    }
    command
        .output()
        .unwrap_or_else(|error| panic!("failed to spawn canvas {args:?}: {error}"))
}

#[test]
fn canvas_offline_returns_structured_error() {
    let temp = TempDir::new().expect("temp dir");

    // --- no host manifest at all -----------------------------------------
    for args in [
        vec!["context"],
        vec!["resource", "drafts/plan.md"],
        vec!["operation", "noop", "{}"],
    ] {
        let output = run_canvas(temp.path(), &args, None);
        assert!(
            output.status.success(),
            "canvas {args:?} must exit 0 with a structured offline error, got {:?}\nstderr:\n{}",
            output.status,
            stderr_text(&output)
        );
        let value = parse_single_json_stdout(&output, "canvas offline");
        assert_eq!(value["ok"], json!(false));
        assert_eq!(value["error"]["code"], json!("canvas_offline"));
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("manifest"),
            "offline error should explain the missing host manifest: {value}"
        );
        assert_no_panic(&stderr_text(&output), "canvas offline");
        assert!(
            !stdout_text(&output).contains("panicked"),
            "stdout must stay structured JSON"
        );
    }

    // --- corrupt manifest --------------------------------------------------
    let corrupt = temp.path().join("corrupt-manifest.json");
    fs::write(&corrupt, b"not json at all").unwrap();
    let output = run_canvas(temp.path(), &["context"], Some(&corrupt));
    assert!(
        output.status.success(),
        "corrupt manifest must not abort the CLI"
    );
    let value = parse_single_json_stdout(&output, "canvas corrupt manifest");
    assert_eq!(value["ok"], json!(false));
    assert_eq!(value["error"]["code"], json!("invalid_manifest"));
    assert!(!value["error"]["message"].as_str().unwrap_or("").is_empty());
    assert_no_panic(&stderr_text(&output), "canvas corrupt manifest");

    // --- manifest path that cannot be read ---------------------------------
    let missing = temp.path().join("does-not-exist.json");
    let output = run_canvas(temp.path(), &["context"], Some(&missing));
    assert!(output.status.success());
    let value = parse_single_json_stdout(&output, "canvas missing manifest");
    assert_eq!(value["ok"], json!(false));
    assert_eq!(value["error"]["code"], json!("invalid_manifest"));

    // A directory is not a readable manifest either.
    let output = run_canvas(temp.path(), &["resource", "x"], Some(temp.path()));
    assert!(output.status.success());
    let value = parse_single_json_stdout(&output, "canvas directory manifest");
    assert_eq!(value["error"]["code"], json!("invalid_manifest"));

    // Offline canvas commands must not create runtime state as a side effect.
    assert!(
        !temp.path().join(".woohaa3-state").exists(),
        "offline canvas commands must not create a state directory"
    );
}
