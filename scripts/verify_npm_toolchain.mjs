#!/usr/bin/env node

import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const [toolchainRootArgument, ...expectationArguments] = process.argv.slice(2);

if (!toolchainRootArgument || expectationArguments.length === 0) {
  throw new Error(
    "usage: verify_npm_toolchain.mjs <npm-root> <package=version> [...]",
  );
}

const expected = new Map();
for (const expectation of expectationArguments) {
  const separator = expectation.lastIndexOf("=");
  if (separator <= 0 || separator === expectation.length - 1) {
    throw new Error(`invalid package expectation: ${expectation}`);
  }
  const name = expectation.slice(0, separator);
  const version = expectation.slice(separator + 1);
  if (expected.has(name)) {
    throw new Error(`duplicate package expectation: ${name}`);
  }
  expected.set(name, version);
}

const found = new Map([...expected].map(([name]) => [name, []]));

function inspectDirectory(directory) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.isSymbolicLink() || !entry.isDirectory()) {
      continue;
    }
    const child = join(directory, entry.name);
    if (entry.name === "node_modules" || directory.includes("node_modules")) {
      inspectPackage(child);
    }
    inspectDirectory(child);
  }
}

function inspectPackage(directory) {
  const manifestPath = join(directory, "package.json");
  try {
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    if (found.has(manifest.name)) {
      found.get(manifest.name).push({
        path: manifestPath,
        version: manifest.version,
      });
    }
  } catch (error) {
    if (error?.code !== "ENOENT") {
      throw error;
    }
  }
}

const toolchainRoot = resolve(toolchainRootArgument);
inspectPackage(toolchainRoot);
inspectDirectory(toolchainRoot);

for (const [name, version] of expected) {
  const occurrences = found.get(name);
  if (occurrences.length === 0) {
    throw new Error(`expected package is absent: ${name}@${version}`);
  }
  const mismatches = occurrences.filter((item) => item.version !== version);
  if (mismatches.length > 0) {
    throw new Error(
      `unexpected ${name} versions: ${mismatches
        .map((item) => `${item.version} (${item.path})`)
        .join(", ")}`,
    );
  }
}
