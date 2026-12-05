#!/usr/bin/env node
// Print every package.json in an image whose `name` is one of the given
// packages, as JSON [{name, version, path}] with `path` the package directory.
// scan_exceptions.py accepts an excepted advisory only when the image holds
// exactly the one copy its statement names, so a second copy anywhere (an app
// dependency, a vendored tree) is never covered by the exception.

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const [root, ...names] = process.argv.slice(2);
if (!root || names.length === 0) {
  throw new Error("usage: locate_npm_packages.mjs <root> <package> [...]");
}
const wanted = new Set(names);
const skipped = new Set(["/proc", "/sys", "/dev"]);
const found = [];

function inspect(directory) {
  let entries;
  try {
    entries = readdirSync(directory, { withFileTypes: true });
  } catch (error) {
    if (error?.code === "EACCES" || error?.code === "ENOENT") {
      throw new Error(`cannot read ${directory}: ${error.code}`);
    }
    throw error;
  }
  for (const entry of entries) {
    const child = join(directory, entry.name);
    if (entry.isFile() && entry.name === "package.json") {
      let manifest;
      try {
        manifest = JSON.parse(readFileSync(child, "utf8"));
      } catch {
        continue;
      }
      if (wanted.has(manifest?.name)) {
        found.push({
          name: manifest.name,
          version: String(manifest.version),
          path: directory,
        });
      }
    } else if (entry.isDirectory() && !entry.isSymbolicLink() && !skipped.has(child)) {
      inspect(child);
    }
  }
}

inspect(root);
found.sort((a, b) => a.path.localeCompare(b.path));
process.stdout.write(`${JSON.stringify(found)}\n`);
