import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../scripts/bump-version.js", import.meta.url));
const json = (data: unknown) => `${JSON.stringify(data, null, "  ")}\n`;

// Build a throwaway repo with the four manifest kinds the script touches. The
// marketplace catalog keeps the keywords array compact on one line — biome
// collapses short arrays, so the bump must not reflow it.
function makeRepo(version: string, catalogVersion = version) {
  const dir = mkdtempSync(join(tmpdir(), "bump-"));
  writeFileSync(
    join(dir, "package.json"),
    json({ name: "@x/root", version, dependencies: { "@x/pkg": version } }),
  );
  writeFileSync(join(dir, "plugin.json"), json({ name: "x", version }));
  mkdirSync(join(dir, "packages", "pkg"), { recursive: true });
  writeFileSync(join(dir, "packages", "pkg", "package.json"), json({ name: "@x/pkg", version }));
  mkdirSync(join(dir, ".omp-plugin"), { recursive: true });
  writeFileSync(
    join(dir, ".omp-plugin", "marketplace.json"),
    `{\n  "metadata": {\n    "version": "${catalogVersion}"\n  },\n` +
      `  "plugins": [\n    {\n      "version": "${catalogVersion}",\n` +
      `      "keywords": ["a", "b", "c"]\n    }\n  ]\n}\n`,
  );
  return dir;
}

const run = (dir: string) =>
  spawnSync(process.execPath, [script, "patch"], { cwd: dir, encoding: "utf8" });

describe("bump-version", () => {
  it("bumps the marketplace catalog in lockstep and preserves its formatting", () => {
    const dir = makeRepo("0.9.5");
    try {
      const res = run(dir);
      assert.equal(res.status, 0, res.stderr);
      const text = readFileSync(join(dir, ".omp-plugin", "marketplace.json"), "utf8");
      const catalog = JSON.parse(text);
      assert.equal(catalog.metadata.version, "0.9.6");
      assert.equal(catalog.plugins[0].version, "0.9.6");
      assert.match(text, /"keywords": \["a", "b", "c"\]/);
      assert.equal(JSON.parse(readFileSync(join(dir, "package.json"), "utf8")).version, "0.9.6");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses to bump when the catalog version has drifted from the packages", () => {
    const dir = makeRepo("0.9.5", "0.9.4");
    try {
      const res = run(dir);
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /must match root 0\.9\.5/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("promotes the CHANGELOG [Unreleased] section and retargets its links", () => {
    const dir = makeRepo("0.9.5");
    writeFileSync(
      join(dir, "CHANGELOG.md"),
      [
        "# Changelog",
        "",
        "## [Unreleased]",
        "",
        "### Added",
        "- a new thing",
        "",
        "## [0.9.5] - 2026-10-04",
        "",
        "[Unreleased]: https://github.com/LaansDole/pi-pentest/compare/v0.9.5...HEAD",
        "[0.9.5]: https://github.com/LaansDole/pi-pentest/compare/v0.9.4...v0.9.5",
        "",
      ].join("\n"),
    );
    try {
      const res = run(dir);
      assert.equal(res.status, 0, res.stderr);
      const cl = readFileSync(join(dir, "CHANGELOG.md"), "utf8");
      assert.match(cl, /## \[Unreleased\]/);
      assert.match(cl, /## \[0\.9\.6\] - \d{4}-\d{2}-\d{2}/);
      // The prior Unreleased body moved under the new dated version.
      assert.match(cl, /## \[0\.9\.6\][\s\S]*- a new thing/);
      // Links retargeted: Unreleased compares from the new tag; a version link is added.
      assert.match(cl, /\[Unreleased\]: \S+\/compare\/v0\.9\.6\.\.\.HEAD/);
      assert.match(cl, /\[0\.9\.6\]: \S+\/compare\/v0\.9\.5\.\.\.v0\.9\.6/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
