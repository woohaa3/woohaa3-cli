//! Comprehensive multi-step workflow integration test for the real
//! `woohaa3-cli` binary.
//!
//! The whole scenario lives in **one** temporary project directory:
//!
//! ```text
//! <project>/
//! ├── state/            daemon SQLite + rollouts + identity + writer.lock
//! └── workspaces/       root of `workspace.prepare` (AGENTS.md, runs/, shared/)
//! ```
//!
//! Two of the CLI's derived roots are anchored *inside* the state directory
//! (`<state>/workspace` for `workspace.prepare` and `<state>/media-staging` for
//! provider artifacts — see `src/main.rs`). This test may not change the binary,
//! so it bridges those implementation-chosen paths onto the requested project
//! layout with symlinks created before the daemon starts:
//!
//! * `state/workspace`      -> `workspaces/`
//! * `state/media-staging`  -> `workspaces/director/scene-01/runs/run-01/media-staging`
//!
//! Consequently the *real* workspace tree (the thing audited in step E) is a
//! plain directory tree under `workspaces/`, with no symlinks inside it.
//!
//! Everything else is exercised through the real wire protocols: JSON-RPC 2.0
//! over the daemon's Unix socket, the `woohaa3-provider-v1` reference plugin in
//! `examples/mock-provider`, and the `daemon status|stop` CLI commands.
//!
//! Steps:
//!   A. `workspace.prepare` materializes the canvas tree.
//!   B. `turn.run` (process executor) authors a draft script + a summary note.
//!   C. Sequential mock-provider media generation: image, then video, then a
//!      cancelled third job.
//!   D. Daemon restart: old PID exits cleanly, fresh boot replays the history.
//!   E. Directory + ledger audit: artifacts (magic/size/SHA-256), `media_jobs`
//!      rows, and rollout JSONL files contain metadata only — zero blobs.
//!   F. Clean shutdown: PID dead, `writer.lock` released, no orphans.

#![cfg(unix)]

use std::{
    env,
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tempfile::TempDir;
use woohaa3_kernel::{MediaJob, RuntimeKernel, StateStore};
use woohaa3_protocol::ProviderArtifactRef;

/// The freshly built CLI binary under test.
const BIN: &str = env!("CARGO_BIN_EXE_woohaa3-cli");

/// Generous ceiling for one JSON-RPC round trip / CLI invocation / child exit.
const TIMEOUT: Duration = Duration::from_secs(30);

/// One logical agent session for the whole run.
const SESSION: &str = "scene-01-session";

const PROVIDER: &str = "mock-provider";
const API_KEY: &str = "test-key";
const IMAGE_MODEL: &str = "mock-image-v1";
const VIDEO_MODEL: &str = "mock-video-v1";

const IMAGE_TURN: &str = "turn-image-01";
const VIDEO_TURN: &str = "turn-video-01";
const CANCELLED_TURN: &str = "turn-cancel-01";

const IMAGE_JOB: &str = "job-scene-01-image";
const VIDEO_JOB: &str = "job-scene-01-video";
const CANCELLED_JOB: &str = "job-scene-01-cancelled";

const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// A real draft script written by the `process` executor.
const DRAFT_JS: &str = concat!(
    "// runs/run-01/drafts/scene.js — authored through the daemon process executor.\n",
    "export const scene = {\n",
    "  id: 'scene-01',\n",
    "  shots: ['establish', 'dolly-in', 'close-up'],\n",
    "};\n",
    "\n",
    "export function timeline(scene) {\n",
    "  return scene.shots.map((shot, index) => ({ index, shot, at_seconds: index * 2.5 }));\n",
    "}\n",
);

/// The collaboration note written by the same turn.
const NOTES_MD: &str = concat!(
    "# scene-01 notes\n",
    "\n",
    "- owner: director\n",
    "- run: run-01\n",
    "- draft: runs/run-01/drafts/scene.js\n",
);

/// Appended by the follow-up turn so the run has a real multi-turn history.
const APPEND_LINE: &str = "- generator: mock-provider (mock-image-v1, mock-video-v1)";

// ---------------------------------------------------------------------------
// Process / path helpers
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

fn run_cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args.iter().map(OsStr::new))
        .current_dir(dir)
        .output()
        .unwrap_or_else(|error| panic!("failed to spawn {BIN} {args:?}: {error}"))
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Parse stdout that is documented to be exactly one JSON line.
fn single_json_stdout(output: &Output) -> Result<Value, String> {
    let text = stdout_text(output);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if lines.len() != 1 {
        return Err(format!(
            "expected exactly one JSON line on stdout, got {}:\n{text}",
            lines.len()
        ));
    }
    serde_json::from_str(lines[0]).map_err(|error| format!("invalid JSON ({error}): {}", lines[0]))
}

fn parse_single_json_stdout(output: &Output, context: &str) -> Value {
    assert!(
        output.status.success(),
        "{context} failed with {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout_text(output),
        stderr_text(output)
    );
    single_json_stdout(output).unwrap_or_else(|error| panic!("{context}: {error}"))
}

fn assert_no_panic(stderr: &str, context: &str) {
    for needle in ["panicked", "RUST_BACKTRACE", "thread 'main'"] {
        assert!(
            !stderr.contains(needle),
            "{context} must not panic (found {needle:?})\nstderr:\n{stderr}"
        );
    }
}

/// Compare a JSON path field against an expected path, tolerating symlinked
/// temp roots by falling back to canonical paths.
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

/// POSIX single-quote escaping for the shell snippets handed to the executor.
fn shell_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

fn pid_is_alive(pid: u32) -> bool {
    Path::new("/proc").join(pid.to_string()).exists()
}

fn assert_pid_dead(pid: u32, context: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while pid_is_alive(pid) {
        assert!(
            Instant::now() < deadline,
            "{context}: pid {pid} is still alive after shutdown"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// PIDs whose `/proc/<pid>/cmdline` contains `needle` (Linux-only check).
fn pids_with_cmdline_containing(needle: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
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
        assert!(
            Instant::now() < deadline,
            "orphan processes still reference {needle:?}: {pids:?}"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

/// Provider plugin processes that outlived the daemon (reparented to PID 1).
///
/// Checking `ppid == 1` keeps this assertion precise even when other test
/// binaries run a live mock provider at the same time.
fn orphaned_plugin_pids(entry: &Path) -> Vec<u32> {
    let needle = entry.to_string_lossy().into_owned();
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for dir in entries.flatten() {
        let Some(pid) = dir
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(cmdline) = fs::read(dir.path().join("cmdline")) else {
            continue;
        };
        if !String::from_utf8_lossy(&cmdline)
            .replace('\0', " ")
            .contains(&needle)
        {
            continue;
        }
        let Ok(stat) = fs::read_to_string(dir.path().join("stat")) else {
            continue;
        };
        let Some((_, rest)) = stat.rsplit_once(')') else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let _state = fields.next();
        let parent = fields
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(0);
        if parent <= 1 {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

// ---------------------------------------------------------------------------
// Minimal SHA-256 (no extra dev-dependency may be added, so the digest is
// implemented here exactly like the sibling `e2e.rs` suite).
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
fn sha256_matches_reference_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(&[b'x'; 1000]),
        "44f8354494a5ba03ba1792a8d3e9c534c47a9181980fde7a3f44b06ef2ae7c7f"
    );
}

// ---------------------------------------------------------------------------
// JSON-RPC over the daemon's Unix socket
// ---------------------------------------------------------------------------

fn socket_call(socket: &Path, method: &str, params: Option<Value>, id: u64) -> Value {
    let ident_path = socket
        .parent()
        .expect("socket parent")
        .join("identity.json");
    let ident: Value = serde_json::from_slice(&fs::read(&ident_path).unwrap_or_else(|e| {
        panic!("failed to read {}: {e}", ident_path.display())
    }))
    .expect("parse identity.json");
    let token = ident["token"].as_str().expect("identity.token");
    let workspace_key = ident["workspaceKey"]
        .as_str()
        .expect("identity.workspaceKey");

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
    stream
        .write_all(
            serde_json::to_string(&request)
                .expect("serialize request")
                .as_bytes(),
        )
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .unwrap_or_else(|error| panic!("failed writing {method} to daemon socket: {error}"));

    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .unwrap_or_else(|error| panic!("failed reading {method} response: {error}"));
    assert!(
        !line.trim().is_empty(),
        "daemon returned an empty response to {method}"
    );
    let response: Value = serde_json::from_str(line.trim())
        .unwrap_or_else(|error| panic!("daemon socket {method}: invalid JSON ({error}): {line}"));
    assert_eq!(
        response["jsonrpc"],
        json!("2.0"),
        "{method}: bad JSON-RPC version: {response}"
    );
    assert_eq!(
        response["id"],
        json!(id),
        "{method}: socket response id mismatch: {response}"
    );
    response
}

fn result_of(response: &Value) -> &Value {
    response
        .get("result")
        .unwrap_or_else(|| panic!("expected a success response, got {response}"))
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

// ---------------------------------------------------------------------------
// Daemon child guard
// ---------------------------------------------------------------------------

struct Daemon {
    project: PathBuf,
    state: PathBuf,
    socket: PathBuf,
    child: Child,
    stderr_buf: Arc<Mutex<String>>,
    stderr_reader: Option<JoinHandle<()>>,
    finished: bool,
    next_id: u64,
}

impl Daemon {
    fn start(project: &Path, state: &Path, examples: &Path) -> Self {
        let mut child = Command::new(BIN)
            .arg("daemon")
            .arg("start")
            .arg("--state")
            .arg(state)
            .arg("--ext-dir")
            .arg(examples)
            .current_dir(project)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn daemon start");

        let stderr = child.stderr.take().expect("daemon stderr");
        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&stderr_buf);
        let stderr_reader = thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                let mut guard = sink.lock().expect("daemon stderr mutex");
                guard.push_str(&line);
                guard.push('\n');
            }
        });

        Self {
            project: project.to_path_buf(),
            state: state.to_path_buf(),
            socket: state.join("runtime/daemon.sock"),
            child,
            stderr_buf,
            stderr_reader: Some(stderr_reader),
            finished: false,
            next_id: 0,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn stderr(&self) -> String {
        self.stderr_buf
            .lock()
            .expect("daemon stderr mutex")
            .clone()
    }

    /// Poll `woohaa3-cli daemon status` until the identity and the socket both
    /// report the same live, healthy boot.
    fn wait_healthy(&mut self) -> Value {
        let deadline = Instant::now() + TIMEOUT;
        #[allow(unused_assignments)]
        let mut last: Option<String> = None;
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait daemon") {
                self.finished = true;
                panic!(
                    "daemon exited before becoming healthy: {status}\nstderr:\n{}",
                    self.stderr()
                );
            }

            let project = self.project.clone();
            let state = self.state.to_string_lossy().into_owned();
            let output = run_cli(&project, &["daemon", "status", "--state", state.as_str()]);
            if output.status.success() {
                match single_json_stdout(&output) {
                    Ok(value) => {
                        let boot = value["identity"]["bootId"].as_str().unwrap_or_default();
                        let healthy = value["identity"]["pid"] == json!(self.pid())
                            && value["response"]["result"]["ok"] == json!(true)
                            && !boot.is_empty()
                            && value["response"]["result"]["boot_id"] == json!(boot);
                        if healthy {
                            assert!(
                                self.socket.exists(),
                                "healthy status must come with a bound socket at {}",
                                self.socket.display()
                            );
                            return value;
                        }
                        last = Some(format!("unhealthy status payload: {value}"));
                    }
                    Err(error) => last = Some(error),
                }
            } else {
                last = Some(format!(
                    "daemon status exited {:?}\nstderr:\n{}",
                    output.status,
                    stderr_text(&output)
                ));
            }

            assert!(
                Instant::now() < deadline,
                "daemon never became healthy at {}\nlast error: {last:?}\nstderr:\n{}",
                self.socket.display(),
                self.stderr()
            );
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn call(&mut self, method: &str, params: Option<Value>) -> Value {
        self.next_id += 1;
        socket_call(&self.socket, method, params, self.next_id)
    }

    fn result(&mut self, method: &str, params: Option<Value>) -> Value {
        result_of(&self.call(method, params)).clone()
    }

    fn wait_events(&mut self, session: &str, turn: &str, expected: usize) -> Vec<Value> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let response = self.call("turn.events", Some(events_params(session, turn, None)));
            let events = result_of(&response)["events"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if events.len() >= expected {
                return events;
            }
            assert!(
                Instant::now() < deadline,
                "turn {session}/{turn} only produced {} event(s): {events:?}\nstderr:\n{}",
                events.len(),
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

    /// `woohaa3-cli daemon stop --state <state>`, then wait for a clean exit.
    fn shutdown(&mut self) -> Value {
        let project = self.project.clone();
        let state = self.state.to_string_lossy().into_owned();
        let output = run_cli(&project, &["daemon", "stop", "--state", state.as_str()]);
        let response = parse_single_json_stdout(&output, "daemon stop");
        let exit = self.wait_exit(TIMEOUT);
        assert!(
            exit.success(),
            "daemon must exit 0 after runtime.shutdown, got {exit}\nstderr:\n{}",
            self.stderr()
        );
        assert_no_panic(&self.stderr(), "daemon lifecycle");
        response
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.finished = true;
        }
    }
}

// ---------------------------------------------------------------------------
// Turn authoring helpers
// ---------------------------------------------------------------------------

/// `process`-executor argv that writes the draft script and the note.
fn authoring_argv(canvas_root: &Path) -> Vec<String> {
    let draft = canvas_root.join("runs/run-01/drafts/scene.js");
    let notes = canvas_root.join("shared/notes.md");
    let script = format!(
        "set -eu\n\
         mkdir -p {draft_dir} {notes_dir}\n\
         cat > {draft} <<'WOOHAA3_DRAFT_EOF'\n\
         {DRAFT_JS}\n\
         WOOHAA3_DRAFT_EOF\n\
         cat > {notes} <<'WOOHAA3_NOTES_EOF'\n\
         {NOTES_MD}\n\
         WOOHAA3_NOTES_EOF\n\
         printf 'authored run-01/drafts/scene.js\\n'\n",
        draft_dir = shell_quote(&draft.parent().expect("draft parent").to_string_lossy()),
        notes_dir = shell_quote(&notes.parent().expect("notes parent").to_string_lossy()),
        draft = shell_quote(&draft.to_string_lossy()),
        notes = shell_quote(&notes.to_string_lossy()),
    );
    vec!["sh".to_owned(), "-c".to_owned(), script]
}

/// `process`-executor argv that appends the generator line to the note.
fn append_argv(canvas_root: &Path) -> Vec<String> {
    let notes = canvas_root.join("shared/notes.md");
    let script = format!(
        "set -eu\n\
         printf '%s\\n' {line} >> {notes}\n\
         printf 'appended run-01/notes.md\\n'\n",
        line = shell_quote(APPEND_LINE),
        notes = shell_quote(&notes.to_string_lossy()),
    );
    vec!["sh".to_owned(), "-c".to_owned(), script]
}

fn process_turn_params(session: &str, turn: &str, argv: Vec<String>) -> Value {
    json!({
        "session_id": session,
        "turn_id": turn,
        "executor": "process",
        "argv": argv,
    })
}

fn assert_event_stream(
    events: &[Value],
    boot_id: &str,
    session: &str,
    turn: &str,
    expected_types: &[&str],
) {
    assert_eq!(
        events.len(),
        expected_types.len(),
        "unexpected event count for {session}/{turn}: {events:?}"
    );
    let mut previous = 0u64;
    for (event, expected_type) in events.iter().zip(expected_types) {
        assert_eq!(
            event["event_type"],
            json!(expected_type),
            "unexpected event: {event}"
        );
        assert_eq!(event["session_id"], json!(session));
        assert_eq!(event["turn_id"], json!(turn));
        assert_eq!(
            event["boot_id"],
            json!(boot_id),
            "event boot_id must match the live boot: {event}"
        );
        let cursor = event["cursor"]
            .as_u64()
            .unwrap_or_else(|| panic!("event cursor must be numeric: {event}"));
        assert!(
            cursor > previous,
            "event cursors must be strictly monotonic: {previous} then {cursor}"
        );
        previous = cursor;
        let payload = event["payload_json"]
            .as_str()
            .expect("payload_json must be a string");
        serde_json::from_str::<Value>(payload)
            .unwrap_or_else(|error| panic!("payload_json must be JSON ({error}): {payload}"));
    }
}

// ---------------------------------------------------------------------------
// Provider helpers
// ---------------------------------------------------------------------------

fn submit_generation(daemon: &mut Daemon, model: &str, turn: &str, prompt: &str) -> Value {
    daemon.result(
        "provider.submit",
        Some(json!({
            "provider": PROVIDER,
            "config": {"apiKey": API_KEY},
            "request": {
                "model": model,
                "kind": "generation",
                "input": {"prompt": prompt},
                "turn_id": turn,
                "idempotency_key": format!("idem-{turn}"),
            },
        })),
    )
}

fn provider_status(daemon: &mut Daemon, operation: &str, staging_dir: &Path) -> Value {
    daemon.result(
        "provider.status",
        Some(json!({
            "provider": PROVIDER,
            "config": {"apiKey": API_KEY},
            "operation": operation,
            "staging_dir": staging_dir.to_string_lossy(),
        })),
    )
}

/// Poll `provider.status` until `expected` is reached, returning the final
/// result plus every observed status (so the "running then succeeded" progress
/// is asserted, not assumed).
fn poll_provider_until(
    daemon: &mut Daemon,
    operation: &str,
    staging_dir: &Path,
    expected: &str,
) -> (Value, Vec<String>) {
    let deadline = Instant::now() + TIMEOUT;
    let mut observed = Vec::new();
    loop {
        let status = provider_status(daemon, operation, staging_dir);
        let state = status["status"]
            .as_str()
            .unwrap_or_else(|| panic!("provider.status without a status: {status}"))
            .to_owned();
        observed.push(state.clone());
        if state == expected {
            return (status, observed);
        }
        assert!(
            Instant::now() < deadline,
            "provider operation {operation} never reached {expected:?}, observed {observed:?}"
        );
        thread::sleep(Duration::from_millis(30));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MediaKind {
    Png,
    Mp4,
}

/// A provider artifact reference, captured from the wire and re-audited later.
struct Artifact {
    label: &'static str,
    kind: MediaKind,
    path: PathBuf,
    media_type: String,
    size: u64,
    checksum: String,
}

impl Artifact {
    fn from_json(value: &Value, label: &'static str, kind: MediaKind) -> Self {
        let path = value["path"]
            .as_str()
            .unwrap_or_else(|| panic!("{label}: artifact path missing: {value}"));
        let artifact = Self {
            label,
            kind,
            path: PathBuf::from(path),
            media_type: value["media_type"]
                .as_str()
                .unwrap_or_else(|| panic!("{label}: artifact media_type missing: {value}"))
                .to_owned(),
            size: value["size"]
                .as_u64()
                .unwrap_or_else(|| panic!("{label}: artifact size missing: {value}")),
            checksum: value["checksum"]
                .as_str()
                .unwrap_or_else(|| panic!("{label}: artifact checksum missing: {value}"))
                .to_owned(),
        };
        // Artifacts must be file references, never inline bytes.
        assert!(
            value.get("bytes").is_none() && value.get("data").is_none(),
            "{label}: artifact must not inline bytes: {value}"
        );
        assert!(
            serde_json::to_string(value).map(|s| s.len()).unwrap_or_default() < 4096,
            "{label}: artifact reference is suspiciously large"
        );
        let expected_media_type = match kind {
            MediaKind::Png => "image/png",
            MediaKind::Mp4 => "video/mp4",
        };
        assert_eq!(artifact.media_type, expected_media_type, "{label}");
        artifact
    }

    fn file_name(&self) -> String {
        self.path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    fn protocol_ref(&self) -> ProviderArtifactRef {
        ProviderArtifactRef::new(
            self.path.to_string_lossy().into_owned(),
            self.media_type.clone(),
            self.size,
            self.checksum.clone(),
        )
    }

    /// Full on-disk audit: location, non-emptiness, container magic, size and an
    /// independently computed SHA-256.
    fn verify(&self) {
        let label = self.label;
        assert!(
            self.path.is_file(),
            "{label}: artifact {} is missing",
            self.path.display()
        );
        let bytes = fs::read(&self.path).unwrap_or_else(|error| {
            panic!("{label}: failed to read {}: {error}", self.path.display())
        });
        assert!(!bytes.is_empty(), "{label}: artifact must not be empty");
        assert_eq!(
            bytes.len() as u64,
            self.size,
            "{label}: reported size must match the bytes on disk"
        );
        match self.kind {
            MediaKind::Png => {
                assert!(bytes.len() >= 8, "{label}: PNG must have a header");
                assert_eq!(
                    &bytes[..8],
                    &PNG_MAGIC,
                    "{label}: artifact is not a PNG (bad magic)"
                );
                assert_eq!(self.media_type, "image/png");
            }
            MediaKind::Mp4 => {
                assert!(bytes.len() >= 12, "{label}: MP4 must have a header");
                assert_eq!(
                    &bytes[4..8],
                    b"ftyp",
                    "{label}: MP4 must start with an `ftyp` box"
                );
                assert!(
                    bytes.windows(4).any(|window| window == b"mdat"),
                    "{label}: MP4 must contain an `mdat` box"
                );
                assert_eq!(self.media_type, "video/mp4");
            }
        }
        let digest = sha256_hex(&bytes);
        assert_eq!(
            digest, self.checksum,
            "{label}: independently computed SHA-256 must match the reported checksum"
        );
        assert!(
            self.checksum.len() == 64
                && self.checksum.chars().all(|ch| ch.is_ascii_hexdigit())
                && self.checksum == self.checksum.to_ascii_lowercase(),
            "{label}: checksum must be lower-case hex: {}",
            self.checksum
        );
    }
}

// ---------------------------------------------------------------------------
// Ledger / rollout audits
// ---------------------------------------------------------------------------

fn collect_files_with_extension(root: &Path, extension: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            collect_files_with_extension(&path, extension, out);
        } else if path.extension().and_then(|value| value.to_str()) == Some(extension) {
            out.push(path);
        }
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    needle.len() <= haystack.len() && haystack.windows(needle.len()).any(|window| window == needle)
}

/// Assert every `state/rollouts/**/*.jsonl` file is valid NDJSON and carries no
/// raw media bytes and no base64 payloads.
fn audit_rollouts(rollout_files: &[PathBuf]) {
    assert!(
        !rollout_files.is_empty(),
        "expected rollout JSONL files under state/rollouts"
    );
    for path in rollout_files {
        let bytes = fs::read(path).expect("read rollout file");
        assert!(
            !bytes.is_empty(),
            "{}: rollout file must not be empty",
            path.display()
        );
        let text = std::str::from_utf8(&bytes).unwrap_or_else(|error| {
            panic!("{}: rollout must be UTF-8 text: {error}", path.display())
        });
        assert!(
            text.ends_with('\n'),
            "{}: rollout must end with a newline",
            path.display()
        );
        for (label, needle) in [
            ("PNG magic bytes", PNG_MAGIC.as_slice()),
            ("base64 PNG payload", b"iVBORw0KGgo".as_slice()),
            ("MP4 `ftyp` box", b"ftyp".as_slice()),
            ("MP4 `mdat` box", b"mdat".as_slice()),
        ] {
            assert!(
                !contains_bytes(&bytes, needle),
                "{}: rollout must not contain {label}",
                path.display()
            );
        }

        for (index, line) in text.lines().enumerate() {
            assert!(
                !line.trim().is_empty(),
                "{}: line {} is blank; rollout must be newline-delimited JSON",
                path.display(),
                index + 1
            );
            let event: Value = serde_json::from_str(line).unwrap_or_else(|error| {
                panic!(
                    "{}: line {} is not valid JSON ({error}): {line}",
                    path.display(),
                    index + 1
                )
            });
            let object = event.as_object().unwrap_or_else(|| {
                panic!(
                    "{}: line {} is not a JSON object: {line}",
                    path.display(),
                    index + 1
                )
            });
            for key in [
                "session_id",
                "turn_id",
                "cursor",
                "boot_id",
                "event_type",
                "payload_json",
            ] {
                assert!(
                    object.contains_key(key),
                    "{}: line {} is missing `{key}`: {line}",
                    path.display(),
                    index + 1
                );
            }
            let payload = object["payload_json"].as_str().unwrap_or_else(|| {
                panic!(
                    "{}: line {} has a non-string payload_json",
                    path.display(),
                    index + 1
                )
            });
            serde_json::from_str::<Value>(payload).unwrap_or_else(|error| {
                panic!(
                    "{}: line {} payload_json is not JSON ({error}): {payload}",
                    path.display(),
                    index + 1
                )
            });
            assert!(
                line.len() < 16 * 1024,
                "{}: line {} is suspiciously large ({} bytes)",
                path.display(),
                index + 1,
                line.len()
            );
        }
    }
}

/// The SQLite ledger (and its WAL, where fresh rows actually live) must store
/// metadata only — no PNG/MP4 bytes and no base64 payloads.
fn audit_database_has_no_blobs(state: &Path) {
    let mut scanned = Vec::new();
    for name in ["state.sqlite", "state.sqlite-wal"] {
        let path = state.join(name);
        if !path.is_file() {
            continue;
        }
        let bytes = fs::read(&path).expect("read database file");
        for (label, needle) in [
            ("PNG magic bytes", PNG_MAGIC.as_slice()),
            ("base64 PNG payload", b"iVBORw0KGgo".as_slice()),
            ("MP4 `ftyp` box", b"ftyp".as_slice()),
            ("MP4 `mdat` box", b"mdat".as_slice()),
        ] {
            assert!(
                !contains_bytes(&bytes, needle),
                "{}: database must not contain {label}",
                path.display()
            );
        }
        scanned.push(name);
    }
    assert!(
        scanned.contains(&"state.sqlite"),
        "expected state/state.sqlite to exist, scanned {scanned:?}"
    );
}

// ---------------------------------------------------------------------------
// Step A helpers
// ---------------------------------------------------------------------------

fn assert_workspace_tree(canvas_root: &Path, manifest: &Value) {
    let agents_md = canvas_root.join("AGENTS.md");
    let manifest_path = canvas_root.join(".woohaa3/manifest.json");
    let canvas_md = canvas_root.join(".woohaa3/canvas.md");
    let canvas_bin = canvas_root.join(".woohaa3/bin/woohaa3-canvas");
    let shared = canvas_root.join("shared");
    let drafts = canvas_root.join("runs/run-01/drafts");
    let staging = canvas_root.join("runs/run-01/media-staging");

    for path in [
        &agents_md,
        &manifest_path,
        &canvas_md,
        &canvas_bin,
    ] {
        assert!(
            path.is_file(),
            "workspace.prepare must create {}",
            path.display()
        );
    }
    for path in [&shared, &drafts, &staging] {
        assert!(
            path.is_dir(),
            "workspace.prepare must create directory {}",
            path.display()
        );
    }

    // The manifest on disk is byte-for-byte the RPC result.
    let on_disk: Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest")).expect("json");
    assert_eq!(&on_disk, manifest, "on-disk manifest must equal the RPC result");

    // AGENTS.md is a real rendered guidance document.
    let agents = fs::read_to_string(&agents_md).expect("read AGENTS.md");
    assert!(agents.contains("Discovery is not authorization"));
    assert!(agents.contains("`director`"));
    assert!(agents.contains("sha256:scene-01-prepared"));
    assert!(agents.contains("canvas.read"));
    assert!(!fs::read_to_string(&canvas_md).expect("read canvas.md").is_empty());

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
    assert!(wrapper.contains("WOOHAA3_OWNER='director'"));
    assert!(wrapper.contains("WOOHAA3_RUN_KEY='run-01'"));
}

// ---------------------------------------------------------------------------
// The scenario
// ---------------------------------------------------------------------------

#[test]
fn single_directory_multi_step_workflow_survives_restart_and_clean_shutdown() {
    let examples = examples_dir();
    let plugin_entry = fs::canonicalize(examples.join("mock-provider/provider-plugin.mjs"))
        .expect("canonicalize provider entry");

    // ---- project scaffold: ONE directory, two roots ----------------------
    let project = TempDir::new().expect("project temp dir");
    let project_root = project.path();
    let state = project_root.join("state");
    let workspaces = project_root.join("workspaces");
    fs::create_dir_all(&state).expect("create state dir");
    fs::create_dir_all(&workspaces).expect("create workspaces dir");
    let state_arg = state.to_string_lossy().into_owned();
    // `workspace.prepare` is anchored at `<state>/workspace` by the CLI, so
    // bridge it onto the requested `workspaces/` root.
    symlink(&workspaces, state.join("workspace")).expect("bridge workspace root");

    // ---- daemon start + healthy status ----------------------------------
    let mut daemon = Daemon::start(project_root, &state, &examples);
    let health = daemon.wait_healthy();
    let first_pid = daemon.pid();
    let first_boot = health["identity"]["bootId"]
        .as_str()
        .expect("bootId")
        .to_owned();
    assert_eq!(health["identity"]["pid"], json!(first_pid));
    assert_eq!(health["response"]["result"]["ok"], json!(true));
    assert_eq!(health["response"]["result"]["boot_id"], json!(first_boot));
    assert_same_path(
        &health["identity"]["stateDir"],
        &state,
        "daemon status identity.stateDir",
    );

    let ping = daemon.result("runtime.ping", None);
    assert_eq!(ping["ok"], json!(true));
    assert_eq!(ping["boot_id"], json!(first_boot));
    let status = daemon.result("runtime.status", None);
    assert_eq!(status["ok"], json!(true));
    assert_eq!(status["boot_id"], json!(first_boot));
    assert_eq!(status["shutting_down"], json!(false));
    assert_same_path(&status["state_dir"], &state, "runtime.status state_dir");

    // =====================================================================
    // Step A — workspace setup
    // =====================================================================
    let spec = json!({
        "owner": "director",
        "canvas_id": "scene-01",
        "run_key": "run-01",
        "request_id": "req-scene-01",
        "generation": 1,
        "prepared_hash": "sha256:scene-01-prepared",
        "tool_scope": ["canvas.read", "canvas.write:drafts", "canvas.write:media-staging"],
        "role": "worker",
        "turn_socket": daemon.socket.to_string_lossy(),
    });
    let manifest = daemon.result("workspace.prepare", Some(spec.clone()));
    assert_eq!(manifest["owner"], json!("director"));
    assert_eq!(manifest["canvas_id"], json!("scene-01"));
    assert_eq!(manifest["run_key"], json!("run-01"));
    assert_eq!(manifest["request_id"], json!("req-scene-01"));
    assert_eq!(manifest["generation"], json!(1));
    assert_eq!(manifest["prepared_hash"], json!("sha256:scene-01-prepared"));
    assert_eq!(manifest["schema_version"], json!(1));

    let canvas_root = workspaces.join("director").join("scene-01");
    assert_eq!(
        fs::canonicalize(&canvas_root).expect("canonicalize canvas root"),
        fs::canonicalize(state.join("workspace/director/scene-01"))
            .expect("canonicalize daemon-owned canvas root"),
        "workspaces/ must be the root used by workspace.prepare"
    );
    assert_workspace_tree(&canvas_root, &manifest);

    // Idempotent prepare returns the frozen manifest unchanged.
    assert_eq!(
        daemon.result("workspace.prepare", Some(spec)),
        manifest,
        "re-preparing the same frozen spec must reuse the manifest"
    );

    let run_dir = canvas_root.join("runs/run-01");
    let run_staging = run_dir.join("media-staging");
    // Provider artifacts are staged at `<state>/media-staging` by the CLI;
    // bridge that root onto this run's media-staging directory (created by
    // step A) so the artifacts physically land in the audited workspace tree.
    symlink(&run_staging, state.join("media-staging")).expect("bridge provider staging root");

    // =====================================================================
    // Step B — agent/process script authoring
    // =====================================================================
    let turn_authoring = "turn-run-01-authoring";
    let run = daemon.result(
        "turn.run",
        Some(process_turn_params(
            SESSION,
            turn_authoring,
            authoring_argv(&canvas_root),
        )),
    );
    assert_eq!(run["turn_id"], json!(turn_authoring));
    assert_eq!(run["session_id"], json!(SESSION));
    assert_eq!(run["status"], json!("queued"));

    let authoring_events = daemon.wait_events(SESSION, turn_authoring, 2);
    assert_event_stream(
        &authoring_events,
        &first_boot,
        SESSION,
        turn_authoring,
        &["accepted", "completed"],
    );
    let accepted: Value =
        serde_json::from_str(authoring_events[0]["payload_json"].as_str().unwrap())
            .expect("accepted payload");
    assert_eq!(accepted, json!({"executor": "process"}));
    let completed: Value =
        serde_json::from_str(authoring_events[1]["payload_json"].as_str().unwrap())
            .expect("completed payload");
    assert_eq!(completed["status"], json!(0));
    assert_eq!(
        completed["stdout"],
        json!("authored run-01/drafts/scene.js\n")
    );
    assert_eq!(completed["stderr"], json!(""));

    // Both authored files exist on disk with exactly the expected content.
    let draft = run_dir.join("drafts/scene.js");
    let notes = canvas_root.join("shared/notes.md");
    assert_eq!(
        fs::read_to_string(&draft).expect("read authored draft"),
        format!("{DRAFT_JS}\n"),
        "the executor must have written the real draft script"
    );
    assert_eq!(
        fs::read_to_string(&notes).expect("read authored notes"),
        format!("{NOTES_MD}\n"),
        "the executor must have written the summary note"
    );

    // A follow-up turn appends to the note, giving the run a real history.
    let turn_append = "turn-run-01-append";
    daemon.result(
        "turn.run",
        Some(process_turn_params(
            SESSION,
            turn_append,
            append_argv(&canvas_root),
        )),
    );
    let append_events = daemon.wait_events(SESSION, turn_append, 2);
    assert_event_stream(
        &append_events,
        &first_boot,
        SESSION,
        turn_append,
        &["accepted", "completed"],
    );
    assert_eq!(
        fs::read_to_string(&notes).expect("read appended notes"),
        format!("{NOTES_MD}\n{APPEND_LINE}\n"),
        "the second turn must append its line to the shared note"
    );

    // Cursor replay is strictly exclusive.
    let replay = daemon.result(
        "turn.events",
        Some(events_params(SESSION, turn_authoring, Some(1))),
    );
    let replay_events = replay["events"].as_array().cloned().unwrap_or_default();
    assert_eq!(replay_events.len(), 1);
    assert_eq!(replay_events[0]["event_type"], json!("completed"));
    assert_eq!(replay_events[0]["cursor"], json!(2));
    let exhausted = daemon.result(
        "turn.events",
        Some(events_params(SESSION, turn_authoring, Some(2))),
    );
    assert_eq!(exhausted["events"], json!([]));

    // Snapshot the pre-restart history for the restart comparison.
    let before_restart_authoring = daemon
        .result("turn.events", Some(events_params(SESSION, turn_authoring, None)))["events"]
        .clone();
    let before_restart_append = daemon
        .result("turn.events", Some(events_params(SESSION, turn_append, None)))["events"]
        .clone();
    assert_eq!(before_restart_authoring, json!(authoring_events));
    assert_eq!(before_restart_append, json!(append_events));

    // =====================================================================
    // Step C — sequential media generation through the mock provider
    // =====================================================================
    let manifest_value = daemon.result(
        "provider.manifest",
        Some(json!({"provider": PROVIDER})),
    );
    assert_eq!(manifest_value["protocol"], json!("woohaa3-provider-v1"));
    assert_eq!(manifest_value["name"], json!(PROVIDER));
    assert_eq!(manifest_value["version"], json!("0.1.0"));
    assert_eq!(
        manifest_value["models"]
            .as_array()
            .expect("models array")
            .iter()
            .map(|model| model["id"].clone())
            .collect::<Vec<_>>(),
        vec![json!(IMAGE_MODEL), json!(VIDEO_MODEL)]
    );
    assert!(
        manifest_value["capabilities"]
            .as_array()
            .expect("capabilities")
            .iter()
            .any(|capability| capability == &json!("polling")),
        "the reference provider must advertise polling: {manifest_value}"
    );

    let catalog = daemon.result(
        "provider.catalog",
        Some(json!({"provider": PROVIDER, "config": {"apiKey": API_KEY}})),
    );
    assert_eq!(catalog["provider"], json!(PROVIDER));
    assert_eq!(
        catalog["available_models"],
        json!([IMAGE_MODEL, VIDEO_MODEL])
    );
    assert!(
        catalog["models"]
            .as_array()
            .expect("models")
            .iter()
            .all(|model| model["available"] == json!(true)),
        "every model must be available with an API key: {catalog}"
    );
    // Anonymous mode is unavailable, so the key really is what unlocks them.
    let anonymous = daemon.result(
        "provider.catalog",
        Some(json!({"provider": PROVIDER, "config": {}})),
    );
    assert!(
        anonymous["models"]
            .as_array()
            .expect("models")
            .iter()
            .all(|model| model["available"] == json!(false)),
        "models must be unavailable without an apiKey: {anonymous}"
    );

    // ---- image -----------------------------------------------------------
    let image_submit = submit_generation(
        &mut daemon,
        IMAGE_MODEL,
        IMAGE_TURN,
        "a miniature stage diorama, wide establishing shot",
    );
    assert_eq!(image_submit["turn_id"], json!(IMAGE_TURN));
    assert_eq!(image_submit["status"], json!("queued"));
    let (image_status, image_observed) =
        poll_provider_until(&mut daemon, IMAGE_TURN, &run_staging, "succeeded");
    assert_eq!(
        image_observed.first().map(String::as_str),
        Some("running"),
        "the first poll must observe an in-flight job: {image_observed:?}"
    );
    assert!(
        image_status["message"].is_string(),
        "a succeeded image status carries a message: {image_status}"
    );
    let image_json = image_status["artifacts"]
        .as_array()
        .and_then(|artifacts| artifacts.first())
        .unwrap_or_else(|| panic!("image job produced no artifact: {image_status}"))
        .clone();
    let image = Artifact::from_json(&image_json, "image", MediaKind::Png);
    assert_eq!(
        image.path.extension().and_then(|value| value.to_str()),
        Some("png")
    );
    assert!(image.path.is_file(), "image artifact must exist immediately");

    // ---- video -----------------------------------------------------------
    let video_submit = submit_generation(
        &mut daemon,
        VIDEO_MODEL,
        VIDEO_TURN,
        "a slow dolly-in across the diorama, 3 seconds",
    );
    assert_eq!(video_submit["turn_id"], json!(VIDEO_TURN));
    assert_eq!(video_submit["status"], json!("queued"));
    let (video_status, video_observed) =
        poll_provider_until(&mut daemon, VIDEO_TURN, &run_staging, "succeeded");
    assert_eq!(
        video_observed.first().map(String::as_str),
        Some("running"),
        "the first poll must observe an in-flight job: {video_observed:?}"
    );
    assert!(
        video_status["message"].is_string(),
        "a succeeded video status carries a message: {video_status}"
    );
    let video_json = video_status["artifacts"]
        .as_array()
        .and_then(|artifacts| artifacts.first())
        .unwrap_or_else(|| panic!("video job produced no artifact: {video_status}"))
        .clone();
    let video = Artifact::from_json(&video_json, "video", MediaKind::Mp4);
    assert_eq!(
        video.path.extension().and_then(|value| value.to_str()),
        Some("mp4")
    );
    assert!(video.path.is_file(), "video artifact must exist immediately");
    assert_ne!(
        image.file_name(),
        video.file_name(),
        "each operation must get its own artifact file"
    );

    // ---- third job, cancelled -------------------------------------------
    let cancel_submit = submit_generation(
        &mut daemon,
        IMAGE_MODEL,
        CANCELLED_TURN,
        "a variant poster shot that the director rejects",
    );
    assert_eq!(cancel_submit["turn_id"], json!(CANCELLED_TURN));
    assert_eq!(cancel_submit["status"], json!("queued"));

    let cancel_result = daemon.result(
        "provider.cancel",
        Some(json!({
            "provider": PROVIDER,
            "config": {"apiKey": API_KEY},
            "operation": CANCELLED_TURN,
        })),
    );
    assert_eq!(cancel_result["cancelled"], json!(true));

    let cancelled_status = provider_status(&mut daemon, CANCELLED_TURN, &run_staging);
    assert_eq!(
        cancelled_status["status"],
        json!("cancelled"),
        "a cancelled operation must report `cancelled`: {cancelled_status}"
    );
    assert!(
        cancelled_status.get("artifacts").is_none(),
        "a cancelled operation must not produce artifacts: {cancelled_status}"
    );

    // ---- persist the media ledger (metadata only) -----------------------
    // The daemon never writes `media_jobs` itself (`media generate` is the only
    // writer and cannot run while the daemon holds `writer.lock`); persisting
    // provider references through the kernel's public `StateStore` is exactly
    // what the main repo does. The rows are written while the daemon is live so
    // the restart in step D also proves ledger durability.
    let image_storage_key = format!("runs/run-01/media-staging/{}", image.file_name());
    let video_storage_key = format!("runs/run-01/media-staging/{}", video.file_name());
    {
        let store = StateStore::open(&state).expect("open state store");
        store
            .upsert_media_job(&MediaJob::from_artifact(
                IMAGE_JOB,
                IMAGE_TURN,
                PROVIDER,
                IMAGE_MODEL,
                "succeeded",
                "materialized",
                &image.protocol_ref(),
                Some(image_storage_key),
                now_ms(),
            ))
            .expect("persist the completed image job");
        store
            .upsert_media_job(&MediaJob::from_artifact(
                VIDEO_JOB,
                VIDEO_TURN,
                PROVIDER,
                VIDEO_MODEL,
                "succeeded",
                "materialized",
                &video.protocol_ref(),
                Some(video_storage_key),
                now_ms(),
            ))
            .expect("persist the completed video job");
        store
            .upsert_media_job(&MediaJob {
                job_id: CANCELLED_JOB.to_owned(),
                turn_id: CANCELLED_TURN.to_owned(),
                provider_id: PROVIDER.to_owned(),
                model_id: IMAGE_MODEL.to_owned(),
                status: "cancelled".to_owned(),
                media_state: "cancelled".to_owned(),
                upstream_operation_json: Some(cancel_submit.to_string()),
                storage_key: None,
                artifact_path: None,
                checksum: None,
                media_type: None,
                size_bytes: None,
                error_json: None,
                updated_at: now_ms(),
            })
            .expect("persist the cancelled job");
        // Immediate read-back proves the rows really landed.
        assert_eq!(
            store
                .media_job(IMAGE_JOB)
                .expect("read image job")
                .expect("image job row")
                .status,
            "succeeded"
        );
    }

    // =====================================================================
    // Step D — daemon restart and post-restart verification
    // =====================================================================
    let stop = daemon.shutdown();
    assert_eq!(stop["jsonrpc"], json!("2.0"));
    assert_eq!(stop["id"], json!("stop"));
    assert_eq!(stop["result"], json!({"ok": true}));
    assert_pid_dead(first_pid, "old daemon after `daemon stop`");
    assert!(
        UnixStream::connect(&daemon.socket).is_err(),
        "the old daemon socket must stop accepting connections"
    );
    assert!(
        state.join("runtime/writer.lock").exists(),
        "`writer.lock` file remains on disk (no unlink race) while flock is released"
    );

    // Fresh daemon, same state directory => new boot_id, new PID.
    let mut daemon = Daemon::start(project_root, &state, &examples);
    let health = daemon.wait_healthy();
    let second_pid = daemon.pid();
    let second_boot = health["identity"]["bootId"]
        .as_str()
        .expect("bootId")
        .to_owned();
    assert_ne!(second_pid, first_pid, "the restarted daemon must be a new process");
    assert_ne!(
        second_boot, first_boot,
        "the restarted daemon must boot with a fresh boot_id"
    );
    assert_eq!(health["identity"]["pid"], json!(second_pid));
    assert_same_path(
        &health["identity"]["stateDir"],
        &state,
        "restarted daemon status stateDir",
    );

    // identity.json was rewritten for the new boot.
    let identity: Value =
        serde_json::from_slice(&fs::read(state.join("runtime/identity.json")).expect("identity"))
            .expect("identity json");
    assert_eq!(identity["pid"], json!(second_pid));
    assert_eq!(identity["bootId"], json!(second_boot));

    let ping = daemon.result("runtime.ping", None);
    assert_eq!(ping["boot_id"], json!(second_boot));

    // The pre-restart turn history replays byte-for-byte.
    let replayed_authoring = daemon
        .result("turn.events", Some(events_params(SESSION, turn_authoring, None)))["events"]
        .clone();
    let replayed_append = daemon
        .result("turn.events", Some(events_params(SESSION, turn_append, None)))["events"]
        .clone();
    assert_eq!(
        replayed_authoring, before_restart_authoring,
        "the restarted daemon must replay the authoring turn unchanged"
    );
    assert_eq!(
        replayed_append, before_restart_append,
        "the restarted daemon must replay the append turn unchanged"
    );
    assert!(
        replayed_authoring
            .as_array()
            .expect("events")
            .iter()
            .all(|event| event["boot_id"] == json!(first_boot)),
        "replayed events keep the boot_id that produced them"
    );

    // Cursor semantics still hold after the restart.
    let replay = daemon.result(
        "turn.events",
        Some(events_params(SESSION, turn_authoring, Some(1))),
    );
    let replay_events = replay["events"].as_array().cloned().unwrap_or_default();
    assert_eq!(replay_events.len(), 1);
    assert_eq!(replay_events[0]["cursor"], json!(2));
    let exhausted = daemon.result(
        "turn.events",
        Some(events_params(SESSION, turn_authoring, Some(2))),
    );
    assert_eq!(exhausted["events"], json!([]));

    // The fresh boot can still append new events for the same session.
    let turn_resume = "turn-run-01-resume";
    let resume = daemon.result(
        "turn.run",
        Some(json!({
            "session_id": SESSION,
            "turn_id": turn_resume,
            "executor": "echo",
            "input": {"prompt": "resume after restart"},
        })),
    );
    assert_eq!(resume["turn_id"], json!(turn_resume));
    let resume_events = daemon.wait_events(SESSION, turn_resume, 2);
    assert_event_stream(
        &resume_events,
        &second_boot,
        SESSION,
        turn_resume,
        &["accepted", "completed"],
    );
    let resume_payload: Value =
        serde_json::from_str(resume_events[1]["payload_json"].as_str().unwrap())
            .expect("resume payload");
    assert_eq!(
        resume_payload,
        json!({"output": {"prompt": "resume after restart"}})
    );

    // =====================================================================
    // Step E — comprehensive directory and ledger audit
    // =====================================================================
    // 1. Both artifacts survived the restart, are non-empty, carry the right
    //    container magic, and match the reported size + SHA-256.
    assert!(run_staging.is_dir());
    image.verify();
    video.verify();
    // ...and they physically live inside `runs/run-01/media-staging/`.
    for artifact in [&image, &video] {
        let parent = artifact.path.parent().expect("artifact parent");
        assert_eq!(
            fs::canonicalize(parent).expect("canonicalize artifact parent"),
            fs::canonicalize(&run_staging).expect("canonicalize run staging dir"),
            "{} must be staged in the run's media-staging directory",
            artifact.label
        );
        let mirrored = run_staging.join(artifact.file_name());
        assert!(
            mirrored.is_file(),
            "{} must be visible inside {}",
            artifact.label,
            run_staging.display()
        );
        assert_eq!(
            fs::metadata(&mirrored).expect("stat mirrored artifact").len(),
            artifact.size
        );
    }
    let mut staged_names: Vec<String> = fs::read_dir(&run_staging)
        .expect("list run media-staging")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    staged_names.sort();
    let mut expected_names = vec![image.file_name(), video.file_name()];
    expected_names.sort();
    assert_eq!(
        staged_names, expected_names,
        "the run's media-staging directory must contain exactly the two artifacts"
    );

    // 2. The persisted `media_jobs` ledger records the completed and cancelled
    //    jobs — metadata only.
    let store = StateStore::open(&state).expect("reopen state store");
    let image_job = store
        .media_job(IMAGE_JOB)
        .expect("read image job")
        .expect("the completed image job must survive the restart");
    assert_eq!(image_job.turn_id, IMAGE_TURN);
    assert_eq!(image_job.provider_id, PROVIDER);
    assert_eq!(image_job.model_id, IMAGE_MODEL);
    assert_eq!(image_job.status, "succeeded");
    assert_eq!(image_job.media_state, "materialized");
    assert_eq!(image_job.media_type.as_deref(), Some("image/png"));
    assert_eq!(image_job.size_bytes, Some(image.size));
    assert_eq!(image_job.checksum.as_deref(), Some(image.checksum.as_str()));
    assert_eq!(
        image_job.artifact_path.as_deref(),
        image.path.to_str(),
        "the ledger must reference the artifact path, not its bytes"
    );
    let expected_image_storage_key = format!("runs/run-01/media-staging/{}", image.file_name());
    assert_eq!(
        image_job.storage_key.as_deref(),
        Some(expected_image_storage_key.as_str())
    );

    let video_job = store
        .media_job_by_turn(VIDEO_TURN)
        .expect("read video job by turn")
        .expect("the completed video job must survive the restart");
    assert_eq!(video_job.job_id, VIDEO_JOB);
    assert_eq!(video_job.model_id, VIDEO_MODEL);
    assert_eq!(video_job.status, "succeeded");
    assert_eq!(video_job.media_type.as_deref(), Some("video/mp4"));
    assert_eq!(video_job.size_bytes, Some(video.size));
    assert_eq!(
        video_job.checksum.as_deref(),
        Some(video.checksum.as_str())
    );

    let cancelled_job = store
        .media_job(CANCELLED_JOB)
        .expect("read cancelled job")
        .expect("the cancelled job must survive the restart");
    assert_eq!(cancelled_job.turn_id, CANCELLED_TURN);
    assert_eq!(cancelled_job.status, "cancelled");
    assert_eq!(cancelled_job.media_state, "cancelled");
    assert!(cancelled_job.artifact_path.is_none());
    assert!(cancelled_job.checksum.is_none());
    assert!(cancelled_job.size_bytes.is_none());
    let upstream: Value = serde_json::from_str(
        cancelled_job
            .upstream_operation_json
            .as_deref()
            .expect("cancelled job keeps its upstream operation"),
    )
    .expect("upstream operation must be JSON metadata");
    assert_eq!(upstream["turn_id"], json!(CANCELLED_TURN));

    // Every ledger text column stays small metadata, never a payload.
    for (column, value) in [
        ("artifact_path", image_job.artifact_path.as_deref()),
        ("checksum", image_job.checksum.as_deref()),
        ("media_type", image_job.media_type.as_deref()),
        ("storage_key", image_job.storage_key.as_deref()),
        (
            "upstream_operation_json",
            cancelled_job.upstream_operation_json.as_deref(),
        ),
        ("error_json", image_job.error_json.as_deref()),
    ] {
        if let Some(value) = value {
            assert!(
                value.len() < 4096,
                "media_jobs.{column} looks like a payload blob ({} bytes)",
                value.len()
            );
        }
    }
    drop(store);

    // 3. Neither the SQLite database nor its WAL carries raw media bytes.
    audit_database_has_no_blobs(&state);

    // 4. Every rollout JSONL file is valid NDJSON with no binary/base64 blobs.
    let mut rollout_files = Vec::new();
    collect_files_with_extension(&state.join("rollouts"), "jsonl", &mut rollout_files);
    rollout_files.sort();
    assert!(
        rollout_files.len() >= 3,
        "expected rollout files for all three turns, found {rollout_files:?}"
    );
    audit_rollouts(&rollout_files);

    // =====================================================================
    // Step F — clean shutdown
    // =====================================================================
    let stop = daemon.shutdown();
    assert_eq!(stop["result"], json!({"ok": true}));
    assert_pid_dead(second_pid, "daemon after the final `daemon stop`");
    assert!(
        UnixStream::connect(&daemon.socket).is_err(),
        "the daemon socket must stop accepting connections after the final stop"
    );
    assert!(
        state.join("runtime/writer.lock").exists(),
        "`writer.lock` stays on disk to prevent flock unlink races; lock itself is released"
    );
    assert_no_orphans(&state_arg);
    let leaked_plugins = orphaned_plugin_pids(&plugin_entry);
    assert!(
        leaked_plugins.is_empty(),
        "provider plugin processes leaked after shutdown: {leaked_plugins:?}"
    );

    // The writer lock is genuinely free: a fresh kernel can take it.
    let kernel = RuntimeKernel::open(&state, "post-scenario-verification")
        .expect("writer.lock must be re-acquirable once the daemon is gone");
    assert_ne!(kernel.boot_id, second_boot);
    assert_same_path(
        &json!(kernel.state_dir.to_string_lossy()),
        &state,
        "kernel state_dir",
    );
    drop(kernel);
    let kernel2 = RuntimeKernel::open(&state, "post-scenario-verification-2")
        .expect("the verification kernel must release flock on drop");
    drop(kernel2);

    // Final durability check after the whole lifecycle: ledger + artifacts.
    let store = StateStore::open(&state).expect("final state store");
    assert!(store.media_job(IMAGE_JOB).expect("read").is_some());
    assert!(store.media_job(VIDEO_JOB).expect("read").is_some());
    assert!(store.media_job(CANCELLED_JOB).expect("read").is_some());
    drop(store);
    image.verify();
    video.verify();
    assert_eq!(
        fs::read_to_string(canvas_root.join("runs/run-01/drafts/scene.js"))
            .expect("final draft read"),
        format!("{DRAFT_JS}\n")
    );
    assert_eq!(
        fs::read_to_string(canvas_root.join("shared/notes.md")).expect("final notes read"),
        format!("{NOTES_MD}\n{APPEND_LINE}\n")
    );
}
