#!/usr/bin/env node
// Release manifest and checksum generator for woohaa3-cli.
//
// Zero npm dependencies: Node's built-in `node:fs`, `node:crypto` and
// `node:path` modules only.
//
// Generate (CI release summary job, after every platform artifact is in place):
//   node scripts/generate-manifest.mjs \
//     --dir dist --version 0.1.0 --out dist/manifest.json --sums dist/SHA256SUMS.txt
//
// Verify (release gate; exits non-zero on any mismatch or missing file):
//   node scripts/generate-manifest.mjs --verify dist/manifest.json --dir dist \
//     [--sums dist/SHA256SUMS.txt] [--allow-missing]
//
// Options:
//   --dir <dir>        directory holding the release archives (required)
//   --version <semver> version recorded in manifest.json (generate mode, required)
//   --out <file>       manifest.json path (generate mode, required)
//   --sums <file>      SHA256SUMS.txt path (optional, both modes)
//   --verify <file>    verify an existing manifest instead of generating one
//   --built-at <iso>   override builtAt (defaults to now, UTC)
//   --allow-missing    allow fewer than the four canonical platforms
//   -h, --help         print this help
//
// manifest.json shape:
//   {
//     "schemaVersion": 1,
//     "version": "0.1.0",
//     "builtAt": "2026-11-21T00:00:00.000Z",
//     "platforms": {
//       "linux-x64": {
//         "platform": "linux-x64",
//         "target": "x86_64-unknown-linux-gnu",
//         "filename": "woohaa3-cli-linux-x64.tar.gz",
//         "binaryName": "woohaa3-cli",
//         "sha256": "<64 hex chars>",
//         "sizeBytes": 12345678
//       }
//     }
//   }
//
// SHA256SUMS.txt is GNU coreutils format (`<sha256>  <filename>`), covering
// every archive plus manifest.json itself.

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const SCHEMA_VERSION = 1;

// Canonical four-platform release matrix. `target` doubles as the cargo target
// triple and the Zig target in ghostty-vt's build script.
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

const PLATFORM_ORDER = Object.keys(PLATFORMS);
const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

const USAGE = `usage:
  node scripts/generate-manifest.mjs --dir <dir> --version <semver> --out <manifest.json> [--sums <SHA256SUMS.txt>]
  node scripts/generate-manifest.mjs --verify <manifest.json> --dir <dir> [--sums <SHA256SUMS.txt>] [--allow-missing]`;

/** Bad invocation (missing/unknown arguments). Exit code 2. */
class UsageError extends Error {}

/** Failed integrity check (missing archive, hash/size mismatch, bad manifest). Exit code 1. */
class VerifyError extends Error {}

function archiveName(platform) {
  const spec = PLATFORMS[platform];
  if (!spec) throw new UsageError(`unknown platform: ${platform}`);
  return `woohaa3-cli-${platform}.${spec.ext}`;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function rel(file) {
  return path.relative(process.cwd(), file) || file;
}

function sha256File(file) {
  return createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function sha256Bytes(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function parseArgs(argv) {
  const opts = {
    dir: null,
    version: null,
    out: null,
    sums: null,
    verify: null,
    builtAt: null,
    allowMissing: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const value = () => {
      if (i + 1 >= argv.length) throw new UsageError(`missing value for ${arg}`);
      i += 1;
      return argv[i];
    };
    switch (arg) {
      case "--dir":
        opts.dir = value();
        break;
      case "--version":
        opts.version = value();
        break;
      case "--out":
        opts.out = value();
        break;
      case "--sums":
        opts.sums = value();
        break;
      case "--verify":
        opts.verify = value();
        break;
      case "--built-at":
        opts.builtAt = value();
        break;
      case "--allow-missing":
        opts.allowMissing = true;
        break;
      case "-h":
      case "--help":
        opts.help = true;
        break;
      default:
        throw new UsageError(`unknown argument: ${arg}`);
    }
  }

  return opts;
}

function resolveDir(dir) {
  if (!dir) throw new UsageError("--dir is required");
  const abs = path.resolve(dir);
  if (!fs.existsSync(abs)) throw new UsageError(`--dir does not exist: ${dir}`);
  if (!fs.statSync(abs).isDirectory()) {
    throw new UsageError(`--dir is not a directory: ${dir}`);
  }
  return abs;
}

function resolveVersion(version) {
  if (!version) throw new UsageError("--version is required when generating a manifest");
  if (!SEMVER_RE.test(version)) {
    throw new UsageError(`--version must be a semver string (e.g. 0.1.0), got ${JSON.stringify(version)}`);
  }
  return version;
}

function resolveBuiltAt(builtAt) {
  const date = new Date(builtAt);
  if (Number.isNaN(date.getTime())) {
    throw new UsageError(`--built-at must be an ISO timestamp, got ${JSON.stringify(builtAt)}`);
  }
  return date.toISOString();
}

function buildManifest({ dir, version, builtAt, allowMissing }) {
  const missing = [];
  const platforms = {};

  for (const platform of PLATFORM_ORDER) {
    const spec = PLATFORMS[platform];
    const filename = archiveName(platform);
    const file = path.join(dir, filename);
    if (!fs.existsSync(file)) {
      missing.push(filename);
      continue;
    }
    if (!fs.statSync(file).isFile()) {
      throw new UsageError(`${rel(file)} is not a regular file`);
    }
    platforms[platform] = {
      platform,
      target: spec.target,
      filename,
      binaryName: spec.binaryName,
      sha256: sha256File(file),
      sizeBytes: fs.statSync(file).size,
    };
  }

  if (missing.length > 0 && !allowMissing) {
    throw new VerifyError(
      `missing release archives in ${rel(dir)}: ${missing.join(", ")} ` +
        `(pass --allow-missing for a partial manifest)`,
    );
  }
  if (Object.keys(platforms).length === 0) {
    throw new VerifyError(`no woohaa3-cli release archives found in ${rel(dir)}`);
  }

  return { schemaVersion: SCHEMA_VERSION, version, builtAt, platforms };
}

function writeFile(file, contents) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, contents);
}

function generate(opts) {
  if (opts.out === null) throw new UsageError("--out is required when generating a manifest");

  const builtAt = opts.builtAt === null ? new Date().toISOString() : resolveBuiltAt(opts.builtAt);
  const doc = buildManifest({
    dir: opts.dir,
    version: resolveVersion(opts.version),
    builtAt,
    allowMissing: opts.allowMissing,
  });

  const out = path.resolve(opts.out);
  const json = `${JSON.stringify(doc, null, 2)}\n`;
  writeFile(out, json);

  const entries = Object.entries(doc.platforms);
  console.log(
    `manifest: ${rel(out)} (schemaVersion ${doc.schemaVersion}, version ${doc.version}, ` +
      `${entries.length} platform${entries.length === 1 ? "" : "s"})`,
  );
  for (const [platform, entry] of entries) {
    console.log(`  ${platform}: ${entry.filename} ${entry.sha256} ${entry.sizeBytes} bytes`);
  }

  if (opts.sums !== null) {
    const sums = path.resolve(opts.sums);
    const lines = entries.map(([, entry]) => `${entry.sha256}  ${entry.filename}`);
    // The manifest is part of the published checksum list too.
    lines.push(`${sha256Bytes(Buffer.from(json))}  ${path.basename(out)}`);
    writeFile(sums, `${lines.join("\n")}\n`);
    console.log(`sums: ${rel(sums)} (${lines.length} entries)`);
  }
}

function parseSums(text) {
  const map = new Map();
  const lines = text.split("\n");
  lines.forEach((line, index) => {
    const trimmed = line.trim();
    if (trimmed === "") return;
    const match = /^([0-9a-fA-F]{64})[ \t]+\*?(.+)$/.exec(trimmed);
    if (match === null) {
      throw new VerifyError(`malformed checksum line ${index + 1}: ${JSON.stringify(line)}`);
    }
    map.set(match[2].trim(), match[1].toLowerCase());
  });
  return map;
}

function verify(opts, manifestPath) {
  if (opts.out !== null || opts.version !== null) {
    throw new UsageError("--verify does not take --out or --version");
  }

  const file = path.resolve(manifestPath);
  if (!fs.existsSync(file)) throw new VerifyError(`manifest not found: ${rel(file)}`);

  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (error) {
    throw new VerifyError(`manifest is not valid JSON: ${error.message}`);
  }
  if (!isPlainObject(doc)) throw new VerifyError("manifest must be a JSON object");
  if (!isPlainObject(doc.platforms)) {
    throw new VerifyError("platforms must be an object keyed by platform name");
  }

  const errors = [];
  if (doc.schemaVersion !== SCHEMA_VERSION) {
    errors.push(`schemaVersion must be ${SCHEMA_VERSION}, got ${JSON.stringify(doc.schemaVersion)}`);
  }
  if (typeof doc.version !== "string" || !SEMVER_RE.test(doc.version)) {
    errors.push(`version must be a semver string, got ${JSON.stringify(doc.version)}`);
  }
  if (typeof doc.builtAt !== "string" || Number.isNaN(Date.parse(doc.builtAt))) {
    errors.push(`builtAt must be an ISO timestamp, got ${JSON.stringify(doc.builtAt)}`);
  }

  const names = Object.keys(doc.platforms);
  if (names.length === 0) errors.push("platforms must contain at least one entry");
  const declared = new Set(names);
  if (!opts.allowMissing) {
    const absent = PLATFORM_ORDER.filter((platform) => !declared.has(platform));
    if (absent.length > 0) {
      errors.push(`missing platforms: ${absent.join(", ")} (pass --allow-missing for a partial manifest)`);
    }
  }
  const unknown = names.filter((platform) => !PLATFORM_ORDER.includes(platform));
  if (unknown.length > 0) errors.push(`unknown platforms: ${unknown.join(", ")}`);

  const dir = path.resolve(opts.dir);
  for (const platform of names) {
    const entry = doc.platforms[platform];
    if (!isPlainObject(entry)) {
      errors.push(`platforms.${platform} must be an object`);
      continue;
    }
    const spec = PLATFORMS[platform];
    if (spec === undefined) continue;

    if (entry.target !== spec.target) {
      errors.push(`platforms.${platform}.target is ${JSON.stringify(entry.target)}, expected ${spec.target}`);
    }
    const expectedName = archiveName(platform);
    if (entry.filename !== expectedName) {
      errors.push(
        `platforms.${platform}.filename is ${JSON.stringify(entry.filename)}, expected ${expectedName}`,
      );
    }
    if (entry.binaryName !== spec.binaryName) {
      errors.push(
        `platforms.${platform}.binaryName is ${JSON.stringify(entry.binaryName)}, expected ${spec.binaryName}`,
      );
    }
    if (typeof entry.sha256 !== "string" || !SHA256_RE.test(entry.sha256)) {
      errors.push(`platforms.${platform}.sha256 is not a 64-character lowercase hex digest`);
    }
    if (!Number.isInteger(entry.sizeBytes) || entry.sizeBytes <= 0) {
      errors.push(`platforms.${platform}.sizeBytes must be a positive integer`);
    }
    if (typeof entry.filename !== "string" || entry.filename === "") continue;

    const resolved = path.resolve(dir, entry.filename);
    const inner = path.relative(dir, resolved);
    if (inner.startsWith("..") || path.isAbsolute(inner)) {
      errors.push(`platforms.${platform}.filename escapes --dir: ${entry.filename}`);
      continue;
    }
    if (!fs.existsSync(resolved)) {
      errors.push(`missing archive: ${rel(resolved)}`);
      continue;
    }

    const size = fs.statSync(resolved).size;
    if (size !== entry.sizeBytes) {
      errors.push(
        `size mismatch for ${entry.filename}: manifest says ${entry.sizeBytes} bytes, file is ${size}`,
      );
    }
    const digest = sha256File(resolved);
    if (digest !== entry.sha256) {
      errors.push(
        `sha256 mismatch for ${entry.filename}: manifest says ${entry.sha256}, file is ${digest}`,
      );
    }
  }

  if (opts.sums !== null) {
    const sums = path.resolve(opts.sums);
    if (!fs.existsSync(sums)) {
      errors.push(`checksum file not found: ${rel(sums)}`);
    } else {
      const expected = new Map();
      for (const platform of names) {
        const entry = doc.platforms[platform];
        if (isPlainObject(entry) && typeof entry.filename === "string" && typeof entry.sha256 === "string") {
          expected.set(entry.filename, entry.sha256);
        }
      }
      expected.set(path.basename(file), sha256Bytes(fs.readFileSync(file)));

      const actual = parseSums(fs.readFileSync(sums, "utf8"));
      for (const [name, digest] of expected) {
        if (!actual.has(name)) {
          errors.push(`checksum file is missing ${name}`);
        } else if (actual.get(name) !== digest) {
          errors.push(`checksum mismatch for ${name} in ${rel(sums)}`);
        }
      }
      for (const name of actual.keys()) {
        if (!expected.has(name)) errors.push(`checksum file has unexpected entry ${name}`);
      }
    }
  }

  if (errors.length > 0) {
    for (const error of errors) console.error(`  - ${error}`);
    throw new VerifyError(
      `${errors.length} verification problem${errors.length === 1 ? "" : "s"} in ${rel(file)}`,
    );
  }

  const count = names.length;
  console.log(
    `verify: OK (schemaVersion ${doc.schemaVersion}, version ${doc.version}, ` +
      `${count} platform${count === 1 ? "" : "s"})`,
  );
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    console.log(USAGE);
    return;
  }

  opts.dir = resolveDir(opts.dir);
  if (opts.verify !== null) {
    verify(opts, opts.verify);
  } else {
    generate(opts);
  }
}

try {
  main();
} catch (error) {
  console.error(`error: ${error.message}`);
  process.exitCode = error instanceof UsageError ? 2 : 1;
}
