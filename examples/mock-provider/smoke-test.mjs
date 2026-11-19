#!/usr/bin/env node
// @ts-check
/**
 * End-to-end smoke test for `provider-plugin.mjs`.
 *
 * Spawns the plugin as a child process and speaks the real
 * `woohaa3-provider-v1` JSON-RPC-over-stdio wire protocol to it, exercising all
 * five methods and verifying that the artifact materialized on disk really
 * matches the returned size + SHA-256 checksum.
 *
 * Zero dependencies: only Node built-ins.
 *
 * Usage: node smoke-test.mjs
 * Exit code 0 = all assertions passed.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN = path.join(HERE, 'provider-plugin.mjs');

const JSONRPC_VERSION = '2.0';

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

/** Minimal JSONL JSON-RPC client over a child process' stdio. */
class PluginClient {
  /** @param {string} entry */
  constructor(entry) {
    this.child = spawn(process.execPath, [entry], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env },
    });
    this.nextId = 1;
    /** @type {Map<number, {resolve: (v:any)=>void, reject:(e:Error)=>void}>} */
    this.pending = new Map();
    /** @type {string[]} */
    this.stderrLines = [];
    /** @type {any[]} every parsed stdout message, in order */
    this.stdoutMessages = [];
    this.buffer = '';
    this.closed = false;
    this.exitPromise = new Promise((resolve) => {
      this.child.on('exit', (code, signal) => {
        this.closed = true;
        const reason = new Error(`plugin exited early (code=${code}, signal=${signal})`);
        for (const { reject } of this.pending.values()) reject(reason);
        this.pending.clear();
        resolve({ code, signal });
      });
    });

    this.child.stdout.setEncoding('utf8');
    this.child.stdout.on('data', (chunk) => this._onStdout(chunk));
    this.child.stderr.setEncoding('utf8');
    this.child.stderr.on('data', (chunk) => {
      for (const line of chunk.split('\n')) {
        if (line.trim() !== '') this.stderrLines.push(line);
      }
    });
  }

  /** @param {string} chunk */
  _onStdout(chunk) {
    this.buffer += chunk;
    let index;
    while ((index = this.buffer.indexOf('\n')) !== -1) {
      const line = this.buffer.slice(0, index).trim();
      this.buffer = this.buffer.slice(index + 1);
      if (line === '') continue;
      const message = JSON.parse(line); // throws if the plugin pollutes stdout
      this.stdoutMessages.push(message);
      if (
        message.jsonrpc !== JSONRPC_VERSION ||
        typeof message.id !== 'number' ||
        !this.pending.has(message.id)
      ) {
        continue;
      }
      const { resolve } = this.pending.get(message.id);
      this.pending.delete(message.id);
      resolve(message);
    }
  }

  /**
   * @param {string} method
   * @param {unknown} [params]
   * @returns {Promise<any>} the JSON-RPC `result`
   */
  async call(method, params) {
    const id = this.nextId++;
    const request = { jsonrpc: JSONRPC_VERSION, id, method };
    if (params !== undefined) request.params = params;
    const responsePromise = new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
    });
    this.child.stdin.write(`${JSON.stringify(request)}\n`);
    const response = await responsePromise;
    if (response.error) {
      const err = new Error(`RPC error ${response.error.code}: ${response.error.message}`);
      // @ts-expect-error attach for assertions
      err.rpc = response.error;
      throw err;
    }
    return response.result;
  }

  async stop() {
    if (!this.closed) this.child.stdin.end();
    return this.exitPromise;
  }
}

/** @param {string} name */
async function test(name, fn) {
  try {
    await fn();
    console.log(`  ok - ${name}`);
  } catch (error) {
    console.error(`  FAIL - ${name}`);
    throw error;
  }
}

async function main() {
  const staging = await mkdtemp(path.join(os.tmpdir(), 'mock-provider-smoke-'));
  const client = new PluginClient(PLUGIN);
  let exitInfo;
  try {
    console.log('mock-provider smoke test');

    await test('provider.manifest handshake', async () => {
      const manifest = await client.call('provider.manifest');
      assert.equal(manifest.protocol, 'woohaa3-provider-v1');
      assert.equal(manifest.id, 'mock-provider');
      assert.equal(manifest.name, 'mock-provider');
      assert.equal(manifest.version, '0.1.0');
      assert.deepEqual(manifest.models, ['mock-image-v1', 'mock-video-v1']);
      assert.ok(Array.isArray(manifest.modelDescriptors));
      assert.equal(manifest.modelDescriptors.length, 2);
      assert.equal(manifest.configSchema.type, 'object');
      assert.ok(manifest.configSchema.properties.apiKey);
      assert.equal(manifest.configSchema.properties.apiKey.type, 'string');
      assert.ok(!manifest.configSchema.required.includes('apiKey'), 'apiKey must be optional');
    });

    await test('provider.catalog availability follows config', async () => {
      const anonymous = await client.call('provider.catalog', { config: {} });
      assert.equal(anonymous.models.length, 2);
      assert.equal(anonymous.models[0].id, 'mock-image-v1');
      assert.equal(anonymous.models[1].id, 'mock-video-v1');
      assert.ok(anonymous.models.every((/** @type {any} */ m) => m.available === false));
      assert.ok(anonymous.models[0].modalities.includes('image'));
      assert.ok(anonymous.models[1].modalities.includes('video'));

      const keyed = await client.call('provider.catalog', { config: { apiKey: 'sk-mock' } });
      assert.ok(keyed.models.every((/** @type {any} */ m) => m.available === true));

      const permissive = await client.call('provider.catalog', { config: { allowAnonymous: true } });
      assert.ok(permissive.models.every((/** @type {any} */ m) => m.available === true));
    });

    await test('provider.submit rejects unknown model', async () => {
      await assert.rejects(
        () => client.call('provider.submit', { model: 'nope', kind: 'generation', input: {} }),
        (/** @type {any} */ error) => {
          assert.equal(error.rpc.code, -32602);
          return true;
        },
      );
    });

    /** @type {{turnId: string, operationId: string}} */
    const image = { turnId: '', operationId: '' };

    await test('provider.submit accepts image model and is deterministic', async () => {
      const params = {
        model: 'mock-image-v1',
        kind: 'generation',
        input: { prompt: 'a tiny red pixel' },
        turn_id: 'turn-img-1',
        idempotency_key: 'idem-img-1',
      };
      const first = await client.call('provider.submit', params);
      assert.equal(first.status, 'queued');
      assert.equal(first.turn_id, 'turn-img-1');
      assert.ok(typeof first.operation_id === 'string' && first.operation_id.length > 0);

      const replay = await client.call('provider.submit', params);
      assert.equal(replay.operation_id, first.operation_id, 'operation id must be deterministic');

      image.turnId = first.turn_id;
      image.operationId = first.operation_id;
    });

    await test('provider.status first poll is running at 50%', async () => {
      const status = await client.call('provider.status', {
        turn_id: image.turnId,
        staging_dir: staging,
      });
      assert.equal(status.status, 'running');
      assert.equal(status.progress, 50);
      assert.ok(!status.artifacts || status.artifacts.length === 0);
    });

    await test('provider.status second poll succeeds with a real on-disk PNG', async () => {
      const status = await client.call('provider.status', {
        operation_id: image.operationId,
        staging_dir: staging,
      });
      assert.equal(status.status, 'succeeded');
      assert.equal(status.artifacts.length, 1);
      const artifact = status.artifacts[0];
      assert.equal(artifact.media_type, 'image/png');
      assert.ok(path.isAbsolute(artifact.path), 'artifact path should be usable as-is');

      const bytes = await readFile(artifact.path);
      assert.equal(bytes.length, artifact.size, 'size must match bytes on disk');
      assert.equal(sha256Hex(bytes), artifact.checksum, 'checksum must match file bytes');
      // The file must be a real PNG (signature) and never inlined in the JSON.
      assert.deepEqual(
        [...bytes.subarray(0, 8)],
        [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
      );
      assert.ok(JSON.stringify(status).length < 4096, 'raw bytes must not be embedded in JSON-RPC');
      assert.ok(!('bytes' in artifact) && !('data' in artifact));
    });

    await test('provider.submit + status produce a video artifact', async () => {
      const submitted = await client.call('provider.submit', {
        model: 'mock-video-v1',
        kind: 'generation',
        input: { prompt: 'a one second clip' },
      });
      assert.equal(submitted.status, 'queued');

      const first = await client.call('provider.status', {
        operation_id: submitted.operation_id,
        staging_dir: staging,
      });
      assert.equal(first.status, 'running');

      const second = await client.call('provider.status', {
        operation_id: submitted.operation_id,
        staging_dir: staging,
      });
      assert.equal(second.status, 'succeeded');
      const artifact = second.artifacts[0];
      assert.equal(artifact.media_type, 'video/mp4');

      const bytes = await readFile(artifact.path);
      assert.equal(bytes.length, artifact.size);
      assert.equal(sha256Hex(bytes), artifact.checksum);
      assert.equal(bytes.subarray(4, 8).toString('ascii'), 'ftyp', 'must be an MP4 container');
    });

    await test('provider.cancel marks the operation cancelled', async () => {
      const submitted = await client.call('provider.submit', {
        model: 'mock-image-v1',
        kind: 'generation',
        input: { prompt: 'cancel me' },
      });
      const cancelled = await client.call('provider.cancel', {
        operation_id: submitted.operation_id,
      });
      assert.deepEqual(cancelled, { cancelled: true });

      const status = await client.call('provider.status', {
        operation_id: submitted.operation_id,
        staging_dir: staging,
      });
      assert.equal(status.status, 'cancelled');
    });

    await test('stdout carried only valid JSON-RPC 2.0 with diagnostics on stderr', async () => {
      assert.ok(client.stdoutMessages.length >= 13, 'expected every response on stdout');
      assert.ok(
        client.stdoutMessages.every((m) => m.jsonrpc === '2.0' && 'id' in m),
        'every stdout line must be a JSON-RPC 2.0 message',
      );
      assert.ok(client.stderrLines.length > 0, 'expected diagnostic logging on stderr');
    });

    exitInfo = await client.stop();
    assert.equal(exitInfo.code, 0, `plugin must exit 0 (got ${JSON.stringify(exitInfo)})`);

    await rm(staging, { recursive: true, force: true });
    console.log('\nAll provider-plugin smoke tests passed.');
    process.exit(0);
  } catch (error) {
    console.error('\nSmoke test failed:', error instanceof Error ? error.stack : error);
    await client.stop().catch(() => {});
    await rm(staging, { recursive: true, force: true }).catch(() => {});
    process.exit(1);
  }
}

main();
