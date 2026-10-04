import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MockExtensionAPI } from "../test-utils.ts";

// The host loads the committed dist/ bundles, but every other test imports
// packages/*/src. Import the shipped artifacts on the CURRENT runtime so a bundle
// that throws at import (e.g. bundled undici needing worker_threads.markAsUncloneable,
// which Bun 1.3.x lacks) fails CI instead of failing to load inside OMP/Pi.
const BUNDLES: [name: string, tool: string, command?: string][] = [
  ["pi-casefile", "CaseAdd", "pentest"],
  ["pi-webxp", "http_request"],
  ["pi-xtodo", "todo"],
];

describe("dist bundles", () => {
  for (const [name, tool, command] of BUNDLES) {
    it(`${name} loads on this runtime and registers ${tool}`, async () => {
      // Dynamic import on purpose: a static import of a throwing bundle would abort
      // the whole file instead of failing just this bundle's test.
      const mod = await import(new URL(`../dist/${name}.js`, import.meta.url).href);
      const pi = new MockExtensionAPI();
      await mod.default(pi);
      assert.ok(
        pi.tools.some((t) => t.name === tool),
        `${name} should register ${tool}`,
      );
      if (command) assert.ok(command in pi.commands, `${name} should register /${command}`);
    });
  }
});
