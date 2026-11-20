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
| `provider.manifest` | — | `ProviderManifest` with `models: ProviderModelDesc[]` and `config_schema` |
| `provider.catalog` | `{ config: { apiKey?, allowAnonymous? } }` | `{ provider, version, available_models, models: [ProviderModelDesc & { available }] }` |
| `provider.submit` | `{ config, request: ProviderSubmitRequest }` | `ProviderSubmitResult` |
| `provider.status` | `{ config, operation, staging_dir }` | `ProviderStatusResult` |
| `provider.cancel` | `{ config, operation }` | `{ cancelled: true }` |

The two models are `mock-image-v1` (`image/png`) and `mock-video-v1`
(`video/mp4`). `available` is `true` when `config.apiKey` is a non-empty string
or `config.allowAnonymous === true`.

The provider derives a deterministic internal operation from the canonicalized
submit request, so re-submitting the same request is idempotent. The wire uses
the returned `turn_id` as the `operation` value for status and cancel.

## Artifacts are never inlined

`provider.status` writes the artifact bytes to
`params.staging_dir` (falling back to `/tmp`) as `<operation_id>.png|.mp4` and
returns only a reference. The image is a genuine 70-byte 1x1 PNG; the "video" is
a structurally valid `ftyp`+`mdat` MP4 container. `size` comes from `stat(2)` and
`checksum` is the real SHA-256 digest of the bytes on disk.

`checksum` is emitted as bare lowercase hex.
