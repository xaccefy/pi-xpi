import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const readJson = (path: string) => JSON.parse(readFileSync(join(root, path), "utf8"));
const suffixes = ["casefile", "shared", "webxp", "xtodo"];
const manifests = [
  "package.json",
  ...suffixes.map((suffix) => `packages/pi-${suffix}/package.json`),
];

function assertIdentity(pkg: Record<string, unknown>, directory?: string) {
  assert.equal(pkg.repository?.url, "git+https://github.com/LaansDole/pi-pentest.git");
  assert.equal(pkg.repository?.directory, directory);
  const homepage = directory
    ? `https://github.com/LaansDole/pi-pentest/tree/main/${directory}#readme`
    : "https://github.com/LaansDole/pi-pentest#readme";
  assert.equal(pkg.homepage, homepage);
  assert.equal(pkg.bugs?.url, "https://github.com/LaansDole/pi-pentest/issues");
  assert.equal(pkg.version, readJson("plugin.json").version);
  for (const section of ["dependencies", "optionalDependencies", "devDependencies"]) {
    assert.ok(Object.keys(pkg[section] ?? {}).every((name) => !name.startsWith("@xaccefy/")));
  }
}

describe("fork identity", () => {
  it("owns the umbrella and plugin identities", () => {
    const pkg = readJson("package.json");
    assert.equal(pkg.name, "@laansdole/pi-pentest");
    assert.equal(readJson("plugin.json").name, "pi-pentest");
    assertIdentity(pkg);
    assert.equal(pkg.dependencies["@laansdole/pi-shared"], pkg.version);
  });

  it("owns each workspace manifest and its links", () => {
    for (const suffix of suffixes) {
      const directory = `packages/pi-${suffix}`;
      const pkg = readJson(`${directory}/package.json`);
      assert.equal(pkg.name, `@laansdole/pi-${suffix}`);
      assertIdentity(pkg, directory);
      if (["casefile", "webxp"].includes(suffix)) {
        assert.equal(pkg.dependencies["@laansdole/pi-shared"], pkg.version);
      }
    }
  });

  it("keeps the generated lockfile aligned with the workspaces", () => {
    const lock = Bun.JSONC.parse(readFileSync(join(root, "bun.lock"), "utf8"));
    for (const path of manifests) {
      const key = path === "package.json" ? "" : path.slice(0, -"/package.json".length);
      const pkg = readJson(path);
      assert.equal(lock.workspaces[key].name, pkg.name);
      for (const [name, version] of Object.entries(pkg.dependencies ?? {})) {
        assert.equal(lock.workspaces[key].dependencies[name], version);
      }
    }
    for (const suffix of suffixes) {
      assert.ok(lock.packages[`@laansdole/pi-${suffix}`]);
      assert.equal(
        lock.workspaces[`packages/pi-${suffix}`].version,
        readJson("package.json").version,
      );
    }
  });
});
