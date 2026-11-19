use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::json;
use tempfile::TempDir;
use woohaa3_protocol::{ProviderSubmitRequest, TurnKind, TurnStatus};
use woohaa3_provider_host::{PluginRuntime, ProviderHost, ProviderHostError, scan_provider_plugins};

fn write_plugin(root: &Path, version: &str) -> PathBuf {
    let extension = root.join("demo");
    fs::create_dir_all(&extension).unwrap();
    let script = extension.join("provider.py");
    let source = format!(
        r#"#!/usr/bin/env python3
import json
import os
import sys

with open(os.path.join(os.path.dirname(__file__), "argv.log"), "w") as output:
    output.write(open("/proc/self/cmdline", "rb").read().decode("utf-8", "replace"))

for line in sys.stdin:
    request = json.loads(line)
    method = request["method"]
    request_id = request["id"]
    params = request.get("params") or {{}}
    if method == "provider.manifest":
        result = {{
            "protocol": "woohaa3-provider-v1",
            "name": "demo-{version}",
            "version": "1.0.0",
            "models": [{{"id": "demo", "display_name": "Demo"}}]
        }}
    elif method == "provider.catalog":
        result = {{"config_seen": params["config"]}}
    elif method == "provider.submit":
        result = {{"turn_id": "op-1", "status": "queued"}}
    elif method == "provider.status":
        result = {{
            "turn_id": params["operation"],
            "status": "succeeded",
            "message": params["staging_dir"]
        }}
    elif method == "provider.cancel":
        result = {{"cancelled": params["operation"]}}
    else:
        print(json.dumps({{"jsonrpc": "2.0", "id": request_id,
            "error": {{"code": -32601, "message": "unknown"}}}}), flush=True)
        continue
    print(json.dumps({{"jsonrpc": "2.0", "id": request_id, "result": result}}), flush=True)
"#,
        version = version
    );
    fs::write(&script, source).unwrap();
    let mut permissions = fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&script, permissions).unwrap();
    fs::write(
        extension.join("extension.json"),
        serde_json::to_vec(&json!({
            "id": "demo",
            "version": "1.0.0",
            "providerPlugin": {
                "protocol": "woohaa3-provider-v1",
                "runtime": "native",
                "entry": "provider.py",
                "configPrefix": "demo."
            }
        }))
        .unwrap(),
    )
    .unwrap();
    extension
}

fn create_bad_traversal(root: &Path) {
    let extension = root.join("bad");
    fs::create_dir_all(&extension).unwrap();
    let outside = root.join("outside.py");
    fs::write(
        &outside,
        b"#!/bin/sh
",
    )
    .unwrap();
    fs::write(
        extension.join("extension.json"),
        serde_json::to_vec(&json!({
            "id": "bad",
            "version": "1.0.0",
            "providerPlugin": {
                "protocol": "woohaa3-provider-v1",
                "runtime": "native",
                "entry": "../outside.py",
                "configPrefix": ""
            }
        }))
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn scan_filters_disabled_extensions_and_rejects_traversal() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    write_plugin(root, "one");
    let disabled = root.join(".disabled-ext");
    write_plugin(root, "ignored");
    fs::rename(root.join("demo"), disabled).unwrap();

    let descriptors = scan_provider_plugins(&[root.to_path_buf()]).unwrap();
    assert!(descriptors.is_empty());

    write_plugin(root, "one");
    create_bad_traversal(root);
    let error = scan_provider_plugins(&[root.to_path_buf()]).unwrap_err();
    assert!(matches!(error, ProviderHostError::PathTraversal { .. }));
}

#[tokio::test]
async fn runs_rpc_methods_keeps_secrets_out_of_argv_and_reloads_revision() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let extension = write_plugin(root, "one");
    let descriptors = scan_provider_plugins(&[root.to_path_buf()]).unwrap();
    assert_eq!(descriptors.len(), 1);
    assert_eq!(descriptors[0].runtime, PluginRuntime::Native);
    assert_eq!(descriptors[0].config_prefix, "demo.");
    assert_eq!(descriptors[0].revision.len(), 64);

    let host = ProviderHost::new(descriptors);
    let manifest = host.manifest("demo").await.unwrap();
    assert_eq!(manifest.name, "demo-one");

    let secret = "super-secret-value";
    let catalog = host
        .catalog("demo", json!({"api_key": secret}))
        .await
        .unwrap();
    assert_eq!(catalog["config_seen"]["api_key"], secret);

    let request =
        ProviderSubmitRequest::new("demo", TurnKind::Generation, json!({"prompt": "hello"}));
    let submitted = host
        .submit("demo", json!({"api_key": secret}), request)
        .await
        .unwrap();
    assert_eq!(submitted.turn_id, "op-1");
    assert_eq!(submitted.status, TurnStatus::Queued);

    let staging = root.join("staging");
    fs::create_dir(&staging).unwrap();
    let status = host
        .status("demo", json!({"api_key": secret}), "op-1", &staging)
        .await
        .unwrap();
    assert_eq!(status.status, TurnStatus::Succeeded);
    assert_eq!(status.turn_id, "op-1");

    let cancelled = host
        .cancel("demo", json!({"api_key": secret}), "op-1")
        .await
        .unwrap();
    assert_eq!(cancelled["cancelled"], "op-1");

    let argv = fs::read_to_string(extension.join("argv.log")).unwrap();
    assert!(!argv.contains(secret));

    let old_revision = scan_provider_plugins(&[root.to_path_buf()]).unwrap()[0]
        .revision
        .clone();
    let script = extension.join("provider.py");
    let changed = fs::read_to_string(&script)
        .unwrap()
        .replace("demo-one", "demo-two");
    fs::write(&script, changed).unwrap();
    let reloaded = host.reload(&[root.to_path_buf()]).await.unwrap();
    assert_ne!(old_revision, reloaded[0].revision);
    let manifest = host.manifest("demo").await.unwrap();
    assert_eq!(manifest.name, "demo-two");

    host.shutdown_all().await;
}
