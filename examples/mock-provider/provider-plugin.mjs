#!/usr/bin/env node
// @ts-check
/**
 * Mock provider plugin for the `woohaa3-provider-v1` protocol.
 *
 * Transport: newline-delimited JSON-RPC 2.0 over stdio.
 *   - stdin  : one JSON-RPC request object per line.
 *   - stdout : one JSON-RPC response object per line (NEVER anything else).
 *   - stderr : human-readable diagnostics only.
 *
 * Zero runtime dependencies: only Node built-ins (`node:readline`,
 * `node:fs/promises`, `node:crypto`, `node:path`).
 *
 * Implemented methods
 * -------------------
 *   1. provider.manifest  -> protocol/id/name/version/models + configSchema
 *   2. provider.catalog   -> ProviderModelDesc[] with per-model availability
 *   3. provider.submit    -> ProviderSubmitResult + deterministic operation id
 *   4. provider.status    -> running(50%) first poll, then succeeded with a real
 *                            artifact written to disk (path/size/checksum only,
 *                            never raw bytes on the wire)
 *   5. provider.cancel    -> { cancelled: true }
 *
 * NOTE ON WIRE DIVERGENCE
 * -----------------------
 * `ProviderManifest.models` in `crates/woohaa3-protocol/src/provider.rs` is a
 * `Vec<ProviderModelDesc>`, while the example spec asks the manifest to carry a
 * plain string list. This plugin therefore emits `models: ["mock-image-v1",
 * "mock-video-v1"]` (string ids) **and** `modelDescriptors` (full descriptors)
 * so both shapes are available. Responses tolerate/ignore unknown fields per
 * the protocol's forward-compatibility rule.
 */

import readline from 'node:readline';
import { createHash } from 'node:crypto';
import { mkdir, writeFile, stat } from 'node:fs/promises';
import path from 'node:path';

const PROTOCOL = 'woohaa3-provider-v1';
const PROVIDER_ID = 'mock-provider';
const PROVIDER_VERSION = '0.1.0';

const IMAGE_MODEL = 'mock-image-v1';
const VIDEO_MODEL = 'mock-video-v1';

const JSONRPC_VERSION = '2.0';

// JSON-RPC 2.0 standard error codes (see jsonrpc.rs `RpcErrorCode`).
const ERR_PARSE = -32700;
const ERR_INVALID_REQUEST = -32600;
const ERR_METHOD_NOT_FOUND = -32601;
const ERR_INVALID_PARAMS = -32602;
const ERR_INTERNAL = -32603;

/**
 * A real, valid 1x1 RGBA PNG (70 bytes, magic `\x89PNG\r\n\x1a\n`, CRC-checked
 * IHDR/IDAT/IEND chunks). Embedded as base64 so the plugin stays dependency
 * free while still materializing a genuine decodable image.
 */
const TINY_PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP4z8DwHwAFAAH/VscvDQAAAABJRU5ErkJggg==';

/**
 * @typedef {object} Operation
 * @property {string} operationId
 * @property {string} modelId
 * @property {string} turnId
 * @property {unknown} kind
 * @property {unknown} input
 * @property {number} polls
 * @property {boolean} cancelled
 * @property {boolean} materialized
 */

/** @type {Map<string, Operation>} */
const operations = new Map();
/** @type {Map<string, string>} turn id -> operation id */
const turnIndex = new Map();

/** Diagnostics go to stderr exclusively. */
function log(...args) {
  process.stderr.write(`[mock-provider] ${args.join(' ')}\n`);
}

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

/** Compact, key-sorted JSON so the same logical request always maps to one hash. */
function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

/** Deterministic operation id derived from the submit payload. */
function deriveOperationId(parts) {
  return `op-${sha256Hex(Buffer.from(canonicalJson(parts))).slice(0, 16)}`;
}

function configOf(params) {
  const config = params?.config;
  return config && typeof config === 'object' ? config : {};
}

function apiKeyOf(params) {
  const key = configOf(params).apiKey ?? params?.apiKey;
  return typeof key === 'string' ? key : '';
}

function allowAnonymousOf(params) {
  const flag = configOf(params).allowAnonymous ?? params?.allowAnonymous;
  return flag === true;
}

function isAvailable(params) {
  return apiKeyOf(params).trim() !== '' || allowAnonymousOf(params);
}

function configSchema() {
  return {
    type: 'object',
    // `apiKey` is optional for the mock provider; anonymous mock mode is
    // available via `allowAnonymous`.
    required: [],
    properties: {
      apiKey: {
        type: 'string',
        description: 'Mock API key. Any non-empty value marks models available.',
      },
      allowAnonymous: {
        type: 'boolean',
        default: false,
        description: 'Opt into anonymous mock mode so models are available without an apiKey.',
      },
    },
    additionalProperties: true,
  };
}

function modelDescriptors(params) {
  const available = isAvailable(params);
  return [
    {
      id: IMAGE_MODEL,
      display_name: 'Mock Image v1',
      description: 'Deterministic mock image generator emitting a real 1x1 PNG.',
      modalities: ['text', 'image'],
      available,
    },
    {
      id: VIDEO_MODEL,
      display_name: 'Mock Video v1',
      description: 'Deterministic mock video generator emitting a tiny MP4 container.',
      modalities: ['text', 'video'],
      available,
    },
  ];
}

function manifest(params) {
  return {
    protocol: PROTOCOL,
    // `name` matches ProviderManifest in provider.rs; `id` mirrors extensionId.
    name: PROVIDER_ID,
    id: PROVIDER_ID,
    version: PROVIDER_VERSION,
    description: 'Zero-dependency Node mock provider (woohaa3-provider-v1 reference plugin).',
    // String id list as requested by the example spec.
    models: [IMAGE_MODEL, VIDEO_MODEL],
    // Full ProviderModelDesc entries for hosts that decode that shape.
    modelDescriptors: modelDescriptors(params),
    capabilities: ['image-generation', 'video-generation', 'checksum', 'polling', 'cancel'],
    configSchema: configSchema(),
  };
}

function catalog(params) {
  const models = modelDescriptors(params);
  return {
    provider: PROVIDER_ID,
    version: PROVIDER_VERSION,
    available_models: models.filter((m) => m.available).map((m) => m.id),
    models,
  };
}

function submit(params) {
  const model = params?.model;
  if (typeof model !== 'string' || model.trim() === '') {
    throw rpcError(ERR_INVALID_PARAMS, 'provider.submit requires a non-empty `model` string');
  }
  if (model !== IMAGE_MODEL && model !== VIDEO_MODEL) {
    throw rpcError(
      ERR_INVALID_PARAMS,
      `unknown model: ${model} (expected one of ${IMAGE_MODEL}, ${VIDEO_MODEL})`,
    );
  }

  const idempotencyKey = typeof params?.idempotency_key === 'string' ? params.idempotency_key : undefined;
  const operationId = deriveOperationId({
    model,
    kind: params?.kind ?? null,
    input: params?.input ?? null,
    idempotencyKey: idempotencyKey ?? null,
  });
  const turnId =
    (typeof params?.turn_id === 'string' && params.turn_id) || idempotencyKey || `turn-${operationId}`;

  const existing = operations.get(operationId);
  if (existing) {
    // Idempotent re-submit: reuse the accepted operation as-is.
    existing.turnId = turnId;
    turnIndex.set(turnId, operationId);
    return { turn_id: turnId, status: 'queued', operation_id: operationId, model: model, idempotent_replay: true };
  }

  /** @type {Operation} */
  const operation = {
    operationId,
    modelId: model,
    turnId,
    kind: params?.kind ?? null,
    input: params?.input ?? null,
    polls: 0,
    cancelled: false,
    materialized: false,
  };
  operations.set(operationId, operation);
  turnIndex.set(turnId, operationId);
  log(`submitted ${operationId} (model=${model}, turn=${turnId})`);

  // ProviderSubmitResult wire shape: { turn_id, status }.
  return { turn_id: turnId, status: 'queued', operation_id: operationId, model: model };
}

function lookupOperation(params) {
  const explicitId =
    (typeof params?.operation_id === 'string' && params.operation_id) ||
    (typeof params?.operationId === 'string' && params.operationId) ||
    undefined;
  if (explicitId && operations.has(explicitId)) return operations.get(explicitId);

  const turnId = typeof params?.turn_id === 'string' ? params.turn_id : undefined;
  if (turnId && turnIndex.has(turnId)) return operations.get(turnIndex.get(turnId));
  return undefined;
}

function pngBytes() {
  return Buffer.from(TINY_PNG_BASE64, 'base64');
}

/**
 * Minimal but structurally valid MP4: `ftyp` box followed by an `mdat` box.
 * Not a decodable movie, but real container bytes with correct box lengths.
 */
function mp4Bytes(seed) {
  const brand = Buffer.from('isom', 'ascii');
  const ftypPayload = Buffer.concat([brand, Buffer.alloc(4), brand, brand]);
  const ftyp = Buffer.alloc(8 + ftypPayload.length);
  ftyp.writeUInt32BE(ftyp.length, 0);
  ftyp.write('ftyp', 4, 'ascii');
  ftypPayload.copy(ftyp, 8);

  const payload = Buffer.from(`mock-video:${seed}`.padEnd(64, '.'), 'utf8');
  const mdat = Buffer.alloc(8 + payload.length);
  mdat.writeUInt32BE(mdat.length, 0);
  mdat.write('mdat', 4, 'ascii');
  payload.copy(mdat, 8);

  return Buffer.concat([ftyp, mdat]);
}

async function materialize(operation, params) {
  const isImage = operation.modelId === IMAGE_MODEL;
  const stagingDir =
    (typeof params?.staging_dir === 'string' && params.staging_dir) ||
    (typeof params?.stagingDir === 'string' && params.stagingDir) ||
    (typeof configOf(params).staging_dir === 'string' && configOf(params).staging_dir) ||
    '/tmp';

  const bytes = isImage ? pngBytes() : mp4Bytes(operation.operationId);
  const mediaType = isImage ? 'image/png' : 'video/mp4';
  const extension = isImage ? 'png' : 'mp4';
  const fileName = `${operation.operationId}.${extension}`;

  await mkdir(stagingDir, { recursive: true });
  const filePath = path.join(stagingDir, fileName);
  await writeFile(filePath, bytes);

  const info = await stat(filePath);
  const checksumHex = sha256Hex(bytes);
  operation.materialized = true;
  log(`materialized ${filePath} (${info.size} bytes, sha256=${checksumHex})`);

  return {
    path: filePath,
    media_type: mediaType,
    size: info.size,
    // Bare lowercase hex digest. The protocol doc *suggests* `sha256:<hex>`;
    // both spellings are exposed so either convention can be consumed.
    checksum: checksumHex,
    checksum_hex: checksumHex,
    checksum_algorithm: 'sha256',
    checksum_prefixed: `sha256:${checksumHex}`,
  };
}

async function status(params) {
  const operation = lookupOperation(params);
  if (!operation) {
    throw rpcError(
      ERR_INVALID_PARAMS,
      'provider.status requires a known `operation_id` / `operationId` or `turn_id`',
    );
  }

  if (operation.cancelled) {
    return {
      turn_id: operation.turnId,
      operation_id: operation.operationId,
      status: 'cancelled',
      artifacts: [],
      message: 'operation cancelled',
    };
  }

  if (operation.materialized) {
    // Already produced: recompute the reference without bumping the poll count.
    const artifact = await materialize(operation, params);
    return {
      turn_id: operation.turnId,
      operation_id: operation.operationId,
      status: 'succeeded',
      progress: 100,
      artifacts: [artifact],
      message: 'artifact ready',
    };
  }

  operation.polls += 1;
  if (operation.polls === 1) {
    // First poll: still running.
    return {
      turn_id: operation.turnId,
      operation_id: operation.operationId,
      status: 'running',
      progress: 50,
      message: 'mock generation in progress',
    };
  }

  // Second poll: materialize the artifact and succeed.
  const artifact = await materialize(operation, params);
  return {
    turn_id: operation.turnId,
    operation_id: operation.operationId,
    status: 'succeeded',
    progress: 100,
    artifacts: [artifact],
    message: 'artifact ready',
  };
}

function cancel(params) {
  const operation = lookupOperation(params);
  if (!operation) {
    throw rpcError(
      ERR_INVALID_PARAMS,
      'provider.cancel requires a known `operation_id` / `operationId` or `turn_id`',
    );
  }
  operation.cancelled = true;
  log(`cancelled ${operation.operationId}`);
  return { cancelled: true };
}

function rpcError(code, message, data) {
  const error = /** @type {Error & {rpcCode?: number, rpcData?: unknown}} */ (new Error(message));
  error.rpcCode = code;
  if (data !== undefined) error.rpcData = data;
  return error;
}

const HANDLERS = {
  'provider.manifest': async (params) => manifest(params),
  'provider.catalog': async (params) => catalog(params),
  'provider.submit': async (params) => submit(params),
  'provider.status': async (params) => status(params),
  'provider.cancel': async (params) => cancel(params),
};

async function dispatch(request) {
  const id = request?.id ?? null;
  try {
    if (!request || typeof request !== 'object' || Array.isArray(request)) {
      return errorResponse(id, ERR_INVALID_REQUEST, 'request must be a JSON object');
    }
    if (request.jsonrpc !== JSONRPC_VERSION) {
      return errorResponse(id, ERR_INVALID_REQUEST, `unsupported jsonrpc version: ${request.jsonrpc}`);
    }
    if (typeof request.method !== 'string' || request.method.trim() === '') {
      return errorResponse(id, ERR_INVALID_REQUEST, 'request is missing `method`');
    }
    const handler = HANDLERS[request.method];
    if (!handler) {
      return errorResponse(id, ERR_METHOD_NOT_FOUND, `method not found: ${request.method}`);
    }
    const result = await handler(request.params ?? {});
    return { jsonrpc: JSONRPC_VERSION, id, result };
  } catch (error) {
    const code = typeof error?.rpcCode === 'number' ? error.rpcCode : ERR_INTERNAL;
    return errorResponse(id, code, error?.message ?? String(error), error?.rpcData);
  }
}

function errorResponse(id, code, message, data) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: JSONRPC_VERSION, id, error };
}

function writeLine(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

function main() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  // Serialize request handling so responses stay in request order even though
  // `provider.status` may await disk I/O.
  let queue = Promise.resolve();

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (trimmed === '') return;
    queue = queue.then(async () => {
      let request;
      try {
        request = JSON.parse(trimmed);
      } catch (error) {
        log(`parse error: ${error.message}`);
        writeLine(errorResponse(null, ERR_PARSE, `parse error: ${error.message}`));
        return;
      }
      if (Array.isArray(request)) {
        // Batch requests are not part of this protocol revision.
        writeLine(errorResponse(null, ERR_INVALID_REQUEST, 'batch requests are not supported'));
        return;
      }
      writeLine(await dispatch(request));
    });
  });

  rl.on('close', () => {
    queue.then(() => {
      log('stdin closed, exiting');
      process.exitCode = 0;
    });
  });
}

main();
