#!/usr/bin/env bun
/**
 * Bundle the three extension entry points into self-contained JS under dist/.
 *
 * Marketplace installs only symlink the plugin — they never run `bun install` —
 * so distributed extensions must carry their own deps. We bundle everything
 * (typebox, undici, tough-cookie, open-websearch, pi-shared) and keep only the
 * host-provided @earendil-works/* libraries external (they are optional peers
 * the OMP/Pi host injects at runtime).
 *
 * The ledger worker (packages/pi-casefile/src/ledger-worker-entry.ts) is NOT
 * shipped; in a bundle its `new URL("./ledger-worker-entry.ts")` cannot resolve,
 * so ChainSuggest/CaseContext use the built-in synchronous fallback in
 * ledger-worker.ts. Results are identical; only the event-loop offload is lost.
 */
import { rm } from "node:fs/promises";
import { homedir } from "node:os";

const entries: Record<string, string> = {
  "pi-casefile": "packages/pi-casefile/src/index.ts",
  "pi-webxp": "packages/pi-webxp/src/index.ts",
  "pi-xtodo": "packages/pi-xtodo/index.ts",
};

await rm("dist", { recursive: true, force: true });

for (const [name, entry] of Object.entries(entries)) {
  const result = await Bun.build({
    entrypoints: [entry],
    outdir: "dist",
    target: "node",
    naming: `${name}.js`,
    external: ["@earendil-works/*"],
    minify: false,
  });
  if (!result.success) {
    console.error(`Failed to bundle ${name}:`);
    for (const log of result.logs) console.error(log);
    process.exit(1);
  }
  // bun inlines absolute __filename paths (e.g. undici's CJS shim). Strip the
  // machine-specific prefixes so the committed bundle is portable and byte-stable
  // across machines (CI drift check + no leaked local paths).
  const outPath = `dist/${name}.js`;
  const normalized = (await Bun.file(outPath).text())
    .replaceAll(`${process.cwd()}/`, "")
    .replaceAll(homedir(), "~")
    // undici 8 reads worker_threads.markAsUncloneable with no fallback (Node >= 22 only);
    // Bun 1.3.x lacks it, so every undici class constructor throws at import. Restore the
    // `|| noop` fallback undici <= 7 had, scoped to this bundle (no global patching).
    .replaceAll(
      'var { markAsUncloneable } = __require("node:worker_threads");',
      'var markAsUncloneable = __require("node:worker_threads").markAsUncloneable ?? (() => {});',
    );
  await Bun.write(outPath, normalized);
  console.log(`${name} -> ${outPath} (${(normalized.length / 1024).toFixed(0)} KB)`);
}
