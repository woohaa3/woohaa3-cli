# mock-provider

Zero-dependency Node ESM reference **provider plugin** for the
`woohaa3-provider-v1` protocol. It is a standalone child process that speaks
newline-delimited JSON-RPC 2.0 over stdio:

| stream | contents |
| ------ | -------- |
| stdin  | one JSON-RPC **request** object per line |
| stdout | one JSON-RPC **response** object per line — nothing else |
| stderr | human-readable diagnostics only |

## Files

- `extension.json` — extension manifest (`schemaVersion: 1`, `providerPlugin`
  descriptor: protocol `woohaa3-provider-v1`, runtime `node`,
  entry `./provider-plugin.mjs`, configPrefix `providers.mock`).
- `provider-plugin.mjs` — the plugin (`chmod +x`, `#!/usr/bin/env node`).
- `smoke-test.mjs` — spawns the plugin and tests all five methods end-to-end.

## Run

```sh
node examples/mock-provider/smoke-test.mjs   # exit 0 on success
node examples/mock-provider/provider-plugin.mjs   # interactive JSONL REPL
```

## Methods

| method | request params | result |
| ------ | -------------- | ------ |
| `provider.manifest` | — | `{ protocol, name, id, version, models: [id…], modelDescriptors, capabilities, configSchema }` |
| `provider.catalog` | `{ config: { apiKey?, allowAnonymous? } }` | `{ provider, version, available_models, models: [ProviderModelDesc & { available }] }` |
| `provider.submit` | `{ model, kind, input, turn_id?, idempotency_key?, config? }` | `{ turn_id, status: "queued", operation_id, model }` |
| `provider.status` | `{ operation_id \| operationId \| turn_id, staging_dir? }` | first poll `{ status: "running", progress: 50 }`, second poll `{ status: "succeeded", artifacts: [ProviderArtifactRef] }` |
| `provider.cancel` | `{ operation_id \| operationId \| turn_id }` | `{ cancelled: true }` |

The two models are `mock-image-v1` (`image/png`) and `mock-video-v1`
(`video/mp4`). `available` is `true` when `config.apiKey` is a non-empty string
or `config.allowAnonymous === true`.

`provider.submit` derives a **deterministic** `operation_id` (`op-<sha256/16>`)
from the canonicalized `{model, kind, input, idempotency_key}`, so re-submitting
the same request is idempotent.

## Artifacts are never inlined

`provider.status` writes the artifact bytes to
`params.staging_dir` (falling back to `/tmp`) as `<operation_id>.png|.mp4` and
returns only a reference. The image is a genuine 70-byte 1x1 PNG; the "video" is
a structurally valid `ftyp`+`mdat` MP4 container. `size` comes from `stat(2)` and
`checksum` is the real SHA-256 digest of the bytes on disk.

`checksum` is emitted as **bare lowercase hex** (per the example spec). Because
`crates/woohaa3-protocol/src/provider.rs` *suggests* a `sha256:<hex>` spelling,
the artifact also carries `checksum_hex`, `checksum_algorithm`, and
`checksum_prefixed` for consumers of either convention.

## Deliberate wire notes

- `ProviderManifest` in `provider.rs` names its identity field `name`; this
  plugin emits both `name` and `id` (the extension id).
- The example spec asks the manifest `models` to be a string-id list, so it is
  emitted as `["mock-image-v1", "mock-video-v1"]`, with the full
  `ProviderModelDesc` objects alongside as `modelDescriptors`.
- All responses may carry extra fields; the protocol structs are tolerant of
  unknown fields by design.
