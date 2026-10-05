#!/usr/bin/env node
// Bump the umbrella package and every workspace to the same version.
// All manifests are parsed and validated before any file is changed.
import { existsSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const SEMVER_RE = /^\d+\.\d+\.\d+$/;
const bump = process.argv[2] || "patch";
if (!["patch", "minor", "major"].includes(bump) && !SEMVER_RE.test(bump)) {
  throw new Error(`Expected patch, minor, major, or a newer x.y.z version; got "${bump}"`);
}

function nextVersion(version) {
  if (SEMVER_RE.test(bump)) {
    if (bump.localeCompare(version, undefined, { numeric: true, sensitivity: "base" }) <= 0) {
      throw new Error(`Explicit version ${bump} must be newer than ${version}`);
    }
    return bump;
  }

  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
  if (!match) throw new Error(`Unsupported current version: ${version}`);
  let [major, minor, patch] = [Number(match[1]), Number(match[2]), Number(match[3])];
  if (bump === "major") {
    major++;
    minor = 0;
    patch = 0;
  } else if (bump === "minor") {
    minor++;
    patch = 0;
  } else {
    patch++;
  }
  return `${major}.${minor}.${patch}`;
}

function promoteChangelog(text, prev, next) {
  if (!/^##\s*\[Unreleased\]/im.test(text)) return null;
  const date = new Date().toISOString().slice(0, 10);
  let out = text.replace(/^##\s*\[Unreleased\].*$/im, `## [Unreleased]\n\n## [${next}] - ${date}`);
  // Retarget the Unreleased compare link and add one for the new version, if present.
  out = out.replace(/^\[Unreleased\]:\s*(\S+)$/im, (line, url) => {
    const at = url.indexOf("/compare/");
    if (at === -1) return line;
    const base = url.slice(0, at);
    return `[Unreleased]: ${base}/compare/v${next}...HEAD\n[${next}]: ${base}/compare/v${prev}...v${next}`;
  });
  return out;
}

const format = (data) => `${JSON.stringify(data, null, "  ")}\n`;
const rootDir = process.cwd();
const rootPath = join(rootDir, "package.json");
const packagesDir = join(rootDir, "packages");
if (!existsSync(rootPath) || !existsSync(packagesDir)) {
  throw new Error("Run this script from the Pi Pentest repository root");
}

const workspacePaths = readdirSync(packagesDir, { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => join(packagesDir, entry.name, "package.json"));
const missing = workspacePaths.filter((path) => !existsSync(path));
if (missing.length) throw new Error(`Missing workspace manifest(s): ${missing.join(", ")}`);
const manifestPaths = [rootPath, join(rootDir, "plugin.json"), ...workspacePaths];

// plugin.json (Agent Plugins manifest) carries name + version but no dependency
// sections — the shared update loop below is a no-op for it. It must ride the
// same bump or the manifest drifts from the published packages (it did: 0.8.2
// vs 0.9.0 — the release workflow now rejects such trees).

const manifests = manifestPaths.map((path) => {
  let data;
  try {
    data = JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    throw new Error(`Cannot parse ${path}: ${error.message}`);
  }
  if (typeof data.name !== "string" || typeof data.version !== "string") {
    throw new Error(`${path} must contain string name and version fields`);
  }
  if (!SEMVER_RE.test(data.version)) {
    throw new Error(`${path} has unsupported version ${data.version}`);
  }
  return { path, data };
});

const current = manifests[0].data.version;
const mismatched = manifests.filter(({ data }) => data.version !== current);
if (mismatched.length) {
  throw new Error(
    `Workspace versions must match root ${current}: ${mismatched
      .map(({ data }) => `${data.name}@${data.version}`)
      .join(", ")}`,
  );
}

// The OMP marketplace catalog (.omp-plugin/marketplace.json) carries versions
// nested under metadata.version and each plugins[].version, so it can't ride the
// package.json loop. Validate here; the version strings are rewritten in place
// below (not via JSON.stringify, which would expand the short keywords array that
// biome keeps collapsed). Bump in lockstep or the marketplace advertises a stale
// version (it did: catalog 0.9.4 while packages shipped 0.9.5).
const catalogPath = join(rootDir, ".omp-plugin", "marketplace.json");
let catalogText = existsSync(catalogPath) ? readFileSync(catalogPath, "utf8") : null;
if (catalogText !== null) {
  const catalog = JSON.parse(catalogText);
  const holders = [catalog.metadata, ...(catalog.plugins ?? [])].filter(
    (holder) => holder && typeof holder.version === "string",
  );
  const stale = holders.filter((holder) => holder.version !== current);
  if (stale.length) {
    throw new Error(
      `${catalogPath} versions must match root ${current}: ${stale.map((holder) => holder.version).join(", ")}`,
    );
  }
}

const next = nextVersion(current);
const internalNames = new Set(manifests.map(({ data }) => data.name));
for (const { data } of manifests) {
  data.version = next;
  for (const section of ["dependencies", "optionalDependencies"]) {
    const dependencies = data[section];
    if (!dependencies || typeof dependencies !== "object") continue;
    for (const name of Object.keys(dependencies)) {
      if (internalNames.has(name)) dependencies[name] = next;
    }
  }
}

const writes = manifests.map(({ path, data }) => ({ path, content: format(data) }));
if (catalogText !== null) {
  writes.push({
    path: catalogPath,
    content: catalogText.replaceAll(`"version": "${current}"`, `"version": "${next}"`),
  });
}

// Keep a Changelog: promote [Unreleased] to the new version so the GitHub Release
// workflow can lift the dated section straight into the release notes.
const changelogPath = join(rootDir, "CHANGELOG.md");
if (existsSync(changelogPath)) {
  const promoted = promoteChangelog(readFileSync(changelogPath, "utf8"), current, next);
  if (promoted) writes.push({ path: changelogPath, content: promoted });
}

const temporaryPaths = [];
try {
  for (const { path, content } of writes) {
    const temporary = `${path}.${process.pid}.tmp`;
    writeFileSync(temporary, content, "utf8");
    temporaryPaths.push(temporary);
  }
  for (let i = 0; i < writes.length; i++) {
    renameSync(temporaryPaths[i], writes[i].path);
  }
} finally {
  for (const temporary of temporaryPaths) rmSync(temporary, { force: true });
}

console.log(
  `Bumped ${manifests.length} packages${catalogText !== null ? " + marketplace catalog" : ""}: ${current} -> ${next}`,
);
