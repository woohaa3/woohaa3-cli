// Self-test for scripts/generate-manifest.mjs.
//
//   node --test scripts/generate-manifest.test.mjs
//
// The generator is exercised as a subprocess (the same way CI calls it), so
// these tests cover the CLI contract, exit codes, generated file layout and
// every tamper-detection path. Only Node built-ins are used.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const SCRIPT = path.join(import.meta.dirname, "generate-manifest.mjs");

const PLATFORM_ORDER = ["linux-x64", "linux-arm64", "darwin-arm64", "win32-x64"];
const PLATFORMS = {
  "linux-x64": {
    target: "x86_64-unknown-linux-gnu",
    binaryName: "woohaa3-cli",
    ext: "tar.gz",
  },
  "linux-arm64": {
    target: "aarch64-unknown-linux-gnu",
    binaryName: "woohaa3-cli",
    ext: "tar.gz",
  },
  "darwin-arm64": {
    target: "aarch64-apple-darwin",
    binaryName: "woohaa3-cli",
    ext: "tar.gz",
  },
  "win32-x64": {
    target: "x86_64-pc-windows-msvc",
    binaryName: "woohaa3-cli.exe",
    ext: "zip",
  },
};

const VERSION = "1.2.3";
const BUILT_AT = "2026-11-21T00:00:00.000Z";

function archiveName(platform) {
  return `woohaa3-cli-${platform}.${PLATFORMS[platform].ext}`;
}

function makeDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "woohaa3-cli-manifest-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function makeArchives(dir, platforms = PLATFORM_ORDER) {
  for (const platform of platforms) {
    fs.writeFileSync(path.join(dir, archiveName(platform)), `fixture archive for ${platform}\n`);
  }
}

function run(args, cwd = undefined) {
  return spawnSync(process.execPath, [SCRIPT, ...args], { encoding: "utf8", cwd });
}

function sha256File(file) {
  return createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function generateAll(dir, extra = []) {
  return run([
    "--dir",
    dir,
    "--version",
    VERSION,
    "--out",
    path.join(dir, "manifest.json"),
    "--sums",
    path.join(dir, "SHA256SUMS.txt"),
    "--built-at",
    BUILT_AT,
    ...extra,
  ]);
}

function readManifest(dir) {
  return JSON.parse(fs.readFileSync(path.join(dir, "manifest.json"), "utf8"));
}

function writeManifest(dir, doc) {
  fs.writeFileSync(path.join(dir, "manifest.json"), `${JSON.stringify(doc, null, 2)}\n`);
}

test("generate writes a manifest and SHA256SUMS for all four platforms", (t) => {
  const dir = makeDir(t);
  makeArchives(dir);

  const result = generateAll(dir);
  assert.equal(result.status, 0, result.stderr);

  const doc = readManifest(dir);
  assert.equal(doc.schemaVersion, 1);
  assert.equal(doc.version, VERSION);
  assert.equal(doc.builtAt, BUILT_AT);
  assert.deepEqual(Object.keys(doc.platforms), PLATFORM_ORDER);

  for (const platform of PLATFORM_ORDER) {
    const entry = doc.platforms[platform];
    const file = path.join(dir, archiveName(platform));
    assert.equal(entry.platform, platform);
    assert.equal(entry.target, PLATFORMS[platform].target);
    assert.equal(entry.filename, archiveName(platform));
    assert.equal(entry.binaryName, PLATFORMS[platform].binaryName);
    assert.equal(entry.sha256, sha256File(file));
    assert.equal(entry.sizeBytes, fs.statSync(file).size);
  }
  assert.equal(doc.platforms["win32-x64"].binaryName, "woohaa3-cli.exe");
  assert.match(doc.platforms["win32-x64"].filename, /\.zip$/);
  assert.match(doc.platforms["linux-x64"].filename, /\.tar\.gz$/);

  const lines = fs.readFileSync(path.join(dir, "SHA256SUMS.txt"), "utf8").trimEnd().split("\n");
  assert.equal(lines.length, PLATFORM_ORDER.length + 1);
  assert.equal(lines[0], `${doc.platforms["linux-x64"].sha256}  ${archiveName("linux-x64")}`);
  assert.equal(lines[3], `${doc.platforms["win32-x64"].sha256}  ${archiveName("win32-x64")}`);
  assert.equal(lines[4], `${sha256File(path.join(dir, "manifest.json"))}  manifest.json`);
});

test("verify accepts a manifest it generated", (t) => {
  const dir = makeDir(t);
  makeArchives(dir);
  assert.equal(generateAll(dir).status, 0);

  const result = run([
    "--verify",
    path.join(dir, "manifest.json"),
    "--dir",
    dir,
    "--sums",
    path.join(dir, "SHA256SUMS.txt"),
  ]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /verify: OK \(schemaVersion 1, version 1\.2\.3, 4 platforms\)/);
});

test("verify fails when an archive is tampered with", (t) => {
  const dir = makeDir(t);
  makeArchives(dir);
  assert.equal(generateAll(dir).status, 0);

  fs.appendFileSync(path.join(dir, archiveName("darwin-arm64")), "tampered\n");
  const result = run(["--verify", path.join(dir, "manifest.json"), "--dir", dir]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /sha256 mismatch for woohaa3-cli-darwin-arm64\.tar\.gz/);
  assert.match(result.stderr, /size mismatch for woohaa3-cli-darwin-arm64\.tar\.gz/);
});

test("verify fails when a manifest digest is tampered with", (t) => {
  const dir = makeDir(t);
  makeArchives(dir);
  assert.equal(generateAll(dir).status, 0);

  const doc = readManifest(dir);
  doc.platforms["win32-x64"].sha256 = "0".repeat(64);
  writeManifest(dir, doc);

  const result = run(["--verify", path.join(dir, "manifest.json"), "--dir", dir]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /sha256 mismatch for woohaa3-cli-win32-x64\.zip/);
});

test("verify fails when a declared archive is missing", (t) => {
  const dir = makeDir(t);
  makeArchives(dir);
  assert.equal(generateAll(dir).status, 0);

  fs.rmSync(path.join(dir, archiveName("linux-arm64")));
  const result = run(["--verify", path.join(dir, "manifest.json"), "--dir", dir]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /missing archive: .*woohaa3-cli-linux-arm64\.tar\.gz/);
});

test("verify fails when sizeBytes does not match the file", (t) => {
  const dir = makeDir(t);
  makeArchives(dir);
  assert.equal(generateAll(dir).status, 0);

  const doc = readManifest(dir);
  doc.platforms["linux-x64"].sizeBytes += 1;
  writeManifest(dir, doc);

  const result = run(["--verify", path.join(dir, "manifest.json"), "--dir", dir]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /size mismatch for woohaa3-cli-linux-x64\.tar\.gz/);
});

test("verify fails when SHA256SUMS.txt is tampered with", (t) => {
  const dir = makeDir(t);
  makeArchives(dir);
  assert.equal(generateAll(dir).status, 0);

  const sums = path.join(dir, "SHA256SUMS.txt");
  const lines = fs.readFileSync(sums, "utf8").split("\n");
  lines[0] = `${"f".repeat(64)}  ${archiveName("linux-x64")}`;
  fs.writeFileSync(sums, lines.join("\n"));

  const result = run([
    "--verify",
    path.join(dir, "manifest.json"),
    "--dir",
    dir,
    "--sums",
    sums,
  ]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /checksum mismatch for woohaa3-cli-linux-x64\.tar\.gz/);
});

test("verify rejects an unsupported schemaVersion", (t) => {
  const dir = makeDir(t);
  makeArchives(dir);
  assert.equal(generateAll(dir).status, 0);

  const doc = readManifest(dir);
  doc.schemaVersion = 2;
  writeManifest(dir, doc);

  const result = run(["--verify", path.join(dir, "manifest.json"), "--dir", dir]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /schemaVersion must be 1, got 2/);
});

test("generate fails when a release archive is missing", (t) => {
  const dir = makeDir(t);
  makeArchives(dir, PLATFORM_ORDER.slice(0, 3));

  const result = generateAll(dir);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /missing release archives/);
  assert.match(result.stderr, /woohaa3-cli-win32-x64\.zip/);
  assert.equal(fs.existsSync(path.join(dir, "manifest.json")), false);
});

test("--allow-missing produces a partial manifest that only verifies with the same flag", (t) => {
  const dir = makeDir(t);
  makeArchives(dir, PLATFORM_ORDER.slice(0, 3));

  const result = generateAll(dir, ["--allow-missing"]);
  assert.equal(result.status, 0, result.stderr);

  const doc = readManifest(dir);
  assert.deepEqual(Object.keys(doc.platforms), PLATFORM_ORDER.slice(0, 3));

  const partial = run([
    "--verify",
    path.join(dir, "manifest.json"),
    "--dir",
    dir,
    "--allow-missing",
    "--sums",
    path.join(dir, "SHA256SUMS.txt"),
  ]);
  assert.equal(partial.status, 0, partial.stderr);

  const strict = run(["--verify", path.join(dir, "manifest.json"), "--dir", dir]);
  assert.notEqual(strict.status, 0);
  assert.match(strict.stderr, /missing platforms: win32-x64/);
});

test("generate rejects a non-semver version", (t) => {
  const dir = makeDir(t);
  makeArchives(dir);

  const result = run([
    "--dir",
    dir,
    "--version",
    "1.2",
    "--out",
    path.join(dir, "manifest.json"),
  ]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /--version must be a semver string/);
});

test("usage errors exit with code 2 and explain what is missing", (t) => {
  const dir = makeDir(t);

  const noDir = run(["--version", VERSION, "--out", path.join(dir, "manifest.json")]);
  assert.equal(noDir.status, 2);
  assert.match(noDir.stderr, /--dir is required/);

  const unknown = run(["--dir", dir, "--nope"]);
  assert.equal(unknown.status, 2);
  assert.match(unknown.stderr, /unknown argument: --nope/);

  const noOut = run(["--dir", dir, "--version", VERSION]);
  assert.equal(noOut.status, 2);
  assert.match(noOut.stderr, /--out is required/);

  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--verify <manifest\.json>/);
});
