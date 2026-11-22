//! Full in-process + real PTY holder integration tests for `woohaa3-herdr`.
//!
//! Uses `harness = false` so this test binary can act as its own `hold --socket <path>`
//! PTY holder (mirroring `woohaa3-cli hold --socket <path>`) without needing any external
//! `herdr-core` binary on `PATH` or `HERDR_CORE_BIN`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tempfile::tempdir;
use woohaa3_herdr::{AgentSessionDriver, EmbeddedHerdrDriver, HerdrBackendMode, SessionSpawnSpec};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("hold") {
        let socket = args
            .windows(2)
            .find(|pair| pair[0] == "--socket")
            .map(|pair| PathBuf::from(&pair[1]))
            .expect("hold subcommand requires --socket <path>");
        woohaa3_herdr::run_holder(socket).expect("embedded test holder exited with error");
        return;
    }

    if args.iter().any(|arg| arg == "--list") {
        println!("embedded_pty::no_external_binary_required: test");
        println!("embedded_pty::env_injection_and_lifecycle: test");
        println!("embedded_pty::subscribe_output_streams_and_closes: test");
        println!("embedded_pty::send_input_and_cancel_session_escalates: test");
        println!("embedded_pty::viewer_attach_first_paint_resize_raw_and_osc7501: test");
        return;
    }

    // Explicitly scrub HERDR_CORE_BIN and restrict PATH to system directories that do not
    // contain any external `herdr-core` binary. Done before launching the Tokio runtime so
    // the process is still single-threaded.
    unsafe {
        std::env::remove_var("HERDR_CORE_BIN");
        std::env::remove_var("CARGO_BIN_EXE_herdr-core");
        std::env::remove_var("CARGO_BIN_EXE_herdr_core");
        std::env::set_var("PATH", "/usr/bin:/bin");
    }

    assert!(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .all(|dir| !dir.join("herdr-core").is_file()),
        "test environment must not have external herdr-core on PATH"
    );

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    runtime.block_on(async {
        test_no_external_binary_required().await;
        test_env_injection_and_lifecycle().await;
        test_subscribe_output_streams_and_closes().await;
        test_send_input_and_cancel_session_escalates().await;
        test_viewer_attach_first_paint_resize_raw_and_osc7501().await;
    });
}

async fn wait_for_screen_contains(
    driver: &EmbeddedHerdrDriver,
    id: &str,
    needle: &str,
    timeout: Duration,
) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        let screen = driver.read_screen(id, Some(200)).await.unwrap_or_default();
        if screen.contains(needle) {
            return screen;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for screen of {id} to contain {needle:?}; last screen:\n{screen}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn test_no_external_binary_required() {
    let root = tempdir().unwrap();
    let driver = EmbeddedHerdrDriver::new(root.path().to_path_buf())
        .expect("driver starts in-process without HERDR_CORE_BIN or PATH herdr-core");
    assert_eq!(driver.backend_mode(), &HerdrBackendMode::EmbeddedLibrary);
    assert!(driver.list_sessions().await.unwrap().is_empty());
    driver.shutdown().await.unwrap();
}

async fn test_env_injection_and_lifecycle() {
    let root = tempdir().unwrap();
    let driver = EmbeddedHerdrDriver::new(root.path().to_path_buf()).unwrap();

    let mut env = BTreeMap::new();
    env.insert("WOOHAA3_TEST_ENV".to_owned(), "injected-42".to_owned());
    env.insert("WOOHAA3_SECOND".to_owned(), "hello-pty".to_owned());

    let spec = SessionSpawnSpec::new(
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf 'ENV=%s|%s\\n' \"$WOOHAA3_TEST_ENV\" \"$WOOHAA3_SECOND\"; sleep 10".into(),
        ],
        root.path().to_path_buf(),
        "env-check",
    );
    let handle = driver.start_session_with_env(spec, env).await.unwrap();

    let screen = wait_for_screen_contains(
        &driver,
        &handle.id,
        "ENV=injected-42|hello-pty",
        Duration::from_secs(10),
    )
    .await;
    assert!(screen.contains("ENV=injected-42|hello-pty"));

    let sessions = driver.list_sessions().await.unwrap();
    let found = sessions
        .iter()
        .find(|session| session.id == handle.id)
        .expect("started session must appear in list_sessions");
    assert_eq!(found.name.as_deref(), Some("env-check"));
    assert_eq!(found.state, "live");
    assert!(found.pid.is_some());

    driver.kill(&handle.id).await.unwrap();
    let after_kill = driver.list_sessions().await.unwrap();
    let killed = after_kill
        .iter()
        .find(|session| session.id == handle.id)
        .unwrap();
    assert_eq!(killed.state, "finished");

    driver.shutdown().await.unwrap();
}

async fn test_subscribe_output_streams_and_closes() {
    let root = tempdir().unwrap();
    let driver = EmbeddedHerdrDriver::new(root.path().to_path_buf()).unwrap();

    let spec = SessionSpawnSpec {
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "sleep 0.25; printf 'chunk-one\\n'; sleep 0.15; printf 'chunk-two\\n'".into(),
        ],
        cwd: root.path().to_path_buf(),
        session_name: "stream-pty".into(),
    };
    let handle = driver.start_session(spec).await.unwrap();
    let mut rx = driver.subscribe_output(&handle.id).unwrap();

    let mut captured = Vec::new();
    let stream_done = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(chunk) = rx.recv().await {
            captured.extend_from_slice(&chunk);
        }
    })
    .await;
    assert!(
        stream_done.is_ok(),
        "subscribe_output stream did not close after process exit"
    );

    let text = String::from_utf8_lossy(&captured);
    assert!(
        text.contains("chunk-one") && text.contains("chunk-two"),
        "expected streamed PTY chunks to contain both markers, got: {text:?}"
    );

    let mut cursor = 0;
    let polled = driver.poll_output(&handle.id, &mut cursor).unwrap();
    assert!(cursor > 0);
    assert!(
        polled.as_deref().is_some_and(|s| s.contains("chunk-two")),
        "expected poll_output to contain final output, got: {polled:?}"
    );
    assert_eq!(driver.poll_output(&handle.id, &mut cursor).unwrap(), None);

    driver.shutdown().await.unwrap();
}

async fn test_send_input_and_cancel_session_escalates() {
    let root = tempdir().unwrap();
    let driver = EmbeddedHerdrDriver::new(root.path().to_path_buf()).unwrap();

    // 1. Interactive shell: verify send_input works and cancel_session ends it cleanly.
    let interactive = driver
        .start_session(SessionSpawnSpec {
            argv: vec!["/bin/sh".into()],
            cwd: root.path().to_path_buf(),
            session_name: "interactive".into(),
        })
        .await
        .unwrap();

    driver
        .send_input(&interactive.id, "printf 'typed-marker-ok\\n'")
        .await
        .unwrap();
    let screen = wait_for_screen_contains(
        &driver,
        &interactive.id,
        "typed-marker-ok",
        Duration::from_secs(10),
    )
    .await;
    assert!(screen.contains("typed-marker-ok"));

    driver
        .cancel_session_with_grace(&interactive.id, Duration::from_millis(300))
        .await
        .unwrap();
    let sessions = driver.list_sessions().await.unwrap();
    assert_eq!(
        sessions
            .iter()
            .find(|session| session.id == interactive.id)
            .unwrap()
            .state,
        "finished"
    );

    // 2. Stubborn process trapping INT and TERM: verify cancel_session escalates to kill.
    let stubborn = driver
        .start_session(SessionSpawnSpec {
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "trap '' INT TERM; printf 'trapped-ready\\n'; sleep 60".into(),
            ],
            cwd: root.path().to_path_buf(),
            session_name: "stubborn".into(),
        })
        .await
        .unwrap();

    wait_for_screen_contains(
        &driver,
        &stubborn.id,
        "trapped-ready",
        Duration::from_secs(10),
    )
    .await;

    driver
        .cancel_session_with_grace(&stubborn.id, Duration::from_millis(300))
        .await
        .unwrap();

    let after_cancel = driver.list_sessions().await.unwrap();
    assert_eq!(
        after_cancel
            .iter()
            .find(|session| session.id == stubborn.id)
            .unwrap()
            .state,
        "finished"
    );

    driver.shutdown().await.unwrap();
}

async fn test_viewer_attach_first_paint_resize_raw_and_osc7501() {
    let root = tempdir().unwrap();
    let driver = EmbeddedHerdrDriver::new(root.path().to_path_buf()).unwrap();

    let mut env = BTreeMap::new();
    env.insert("WOOHAA3_SECRET_PROBE".to_owned(), "super-secret-value-999".to_owned());

    let spec = SessionSpawnSpec::new(
        vec![
            "/bin/sh".into(),
            "-c".into(),
            concat!(
                "printf 'READY_ATTACH\\n'; ",
                "IFS= read -r line; ",
                "printf 'GOT:%s\\n' \"$line\"; ",
                "printf '\\033]7501;state=blocked:kind=permission:title=QXBwbHk=:msg=T0s=\\033\\\\'; ",
                "sleep 10"
            )
            .into(),
        ],
        root.path().to_path_buf(),
        "viewer-attach",
    );

    let handle = driver
        .start_session_with_options(spec, env, Some(96), Some(28))
        .await
        .unwrap();

    // Verify secrets were scrubbed from herdr-core's persisted terminals.json.
    let terminals_json = std::fs::read_to_string(driver.paths().state.join("terminals.json"))
        .unwrap_or_default();
    assert!(
        !terminals_json.contains("super-secret-value-999"),
        "secret env must never remain in terminals.json"
    );

    // Wait for initial prompt line to appear.
    wait_for_screen_contains(&driver, &handle.id, "READY_ATTACH", Duration::from_secs(10)).await;

    let detail = driver.get_session_detail(&handle.id).unwrap();
    assert_eq!(detail.state, "live");
    assert_eq!(detail.cols, 96);
    assert_eq!(detail.rows, 28);
    assert!(detail.pid.is_some());

    // 1. First paint via poll_stream(include_first_paint = true).
    let first = driver
        .poll_stream(&handle.id, 0, true, 0)
        .await
        .unwrap();
    let paint_bytes = first.first_paint.expect("first_paint bytes must be present");
    let paint_text = String::from_utf8_lossy(&paint_bytes);
    assert!(
        paint_text.contains("READY_ATTACH"),
        "first_paint should replay screen text, got: {paint_text:?}"
    );
    let mut cursor = first.next_cursor;

    // Also verify direct first_paint().
    let direct_paint = driver.first_paint(&handle.id).unwrap();
    assert!(String::from_utf8_lossy(&direct_paint).contains("READY_ATTACH"));

    // 2. Resize viewport and verify updated dimensions.
    driver.resize(&handle.id, 120, 40).unwrap();
    let resized = driver.get_session_detail(&handle.id).unwrap();
    assert_eq!(resized.cols, 120);
    assert_eq!(resized.rows, 40);

    // 3. write_raw without implicit enter, then send enter to complete `read`.
    driver.write_raw(&handle.id, b"hello-raw").unwrap();
    driver.write_raw(&handle.id, b"\r").unwrap();

    // 4. Long-poll incremental chunks + OSC 7501 status capture.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut streamed = Vec::new();
    let mut saw_osc_blocked = false;
    while Instant::now() < deadline {
        let polled = driver.wait_raw_output(&handle.id, cursor, 500).await.unwrap();
        cursor = polled.next_cursor;
        for (_, chunk) in polled.chunks {
            streamed.extend_from_slice(&chunk);
        }
        if let Some(status) = polled.status.as_ref()
            && status.state == "blocked"
            && status.kind.as_deref() == Some("permission")
        {
            saw_osc_blocked = true;
        }
        if String::from_utf8_lossy(&streamed).contains("GOT:hello-raw") && saw_osc_blocked {
            break;
        }
    }

    let streamed_text = String::from_utf8_lossy(&streamed);
    assert!(
        streamed_text.contains("GOT:hello-raw"),
        "expected incremental raw chunks to contain GOT:hello-raw, got: {streamed_text:?}"
    );
    assert!(
        saw_osc_blocked,
        "expected OSC 7501 blocked/permission status to be captured"
    );

    let final_detail = driver.get_session_detail(&handle.id).unwrap();
    let osc = final_detail
        .status
        .expect("OSC 7501 status should be populated on session detail");
    assert_eq!(osc.state, "blocked");
    assert_eq!(osc.kind.as_deref(), Some("permission"));
    assert_eq!(osc.title, "Apply");
    assert_eq!(osc.msg, "OK");

    driver.kill(&handle.id).await.unwrap();
    let after_kill = driver.get_session_detail(&handle.id).unwrap();
    assert_eq!(after_kill.state, "finished");

    driver.shutdown().await.unwrap();
}
