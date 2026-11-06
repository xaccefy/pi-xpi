# Pi Pentest agent notes

Pi Pentest (`@laansdole/pi-pentest`) is LaansDole's fork of `xaccefy/pi-xpi`, a Bun/TypeScript workspace of security tools for Pi Agent and OMP: casefile tracking, web/exploit lookup, and todos. The root package is an umbrella. Development and tests run against the TypeScript sources in `packages/*/src`, but the **distributed** plugin loads bundled extensions from committed `dist/*.js` (built by `scripts/build-extensions.ts` / `bun run build`): the `pi`/`omp` manifest points at `dist/` so OMP marketplace installs — which only symlink and never run `bun install` — get self-contained extensions. Keep `dist/` current (CI rebuilds and fails on drift); build it with Bun 1.3 (`bunx bun@1.3 scripts/build-extensions.ts`), because newer Bun emits different bundles for every extension.

## Layout

- `packages/pi-casefile/src/`: case ledger, evidence and PoC gates, pipeline, scratchpad; `test/` holds Bun tests.
- `packages/pi-webxp/src/`: web lookup, HTTP request, docs/repo lookup, exploit search; `test/` holds Bun tests.
- `packages/pi-shared/src/`: shared cache/IP-safety utilities; `packages/pi-xtodo/index.ts`: todo extension.
- `test-utils.ts` provides `MockExtensionAPI` for extension registration tests. `agents/`, `skills/`, and `schemas/` are shipped agent prompts, skills, and pipeline stage schemas. See `docs/guide.md` for runtime tool/config behavior.
- `plugin.json` and the root `package.json` declare integration/packaging entry points. Workspace package manifests list shipped files explicitly.
- The published npm scope is `@laansdole`; do not restore upstream `@xaccefy` dependencies, metadata URLs, or install commands. The package directories retain their original names for compatibility; the XP-mode toggle command is `/pentest` (its `PI_XP_MODE` env var and `xp-mode` state file keep the original names).

## Environment and checks

- CI uses Bun 1.3 and `bun install --frozen-lockfile`; locally use `bun install` (root README). `bun.lock` is the workspace lockfile.
- `bun test --isolate` (same as `bun run test`) runs the suite; `bun run test:casefile`, `bun run test:webxp`, and `bun run test:xtodo` select package tests. Tests use `bun:test` and `.test.ts` files.
- `bun run typecheck` runs root `tsc --noEmit --project tsconfig.json` with strict TypeScript; the root config explicitly lists source/test trees and `test-utils.ts`.
- `bun run lint` runs `biome check .`; `bun run format` writes formatting changes across the repo. CI instead uses `bunx @biomejs/biome ci . --diagnostic-level=error`.
- `bash scripts/test-install.sh` is the CI installer smoke test. `bun run bench` runs the machine-confirmation benchmark and writes `bench/results/latest.json`.

## Conventions and pitfalls

- Imports of local TypeScript modules include `.ts`; extension entry points register tools/commands through Pi's `ExtensionAPI`. Keep the umbrella and workspace package `pi.extensions`/`files` manifests aligned with shipped entry points.
- Biome formats with two-space indentation, LF, double quotes, trailing commas, and 100-column width (`biome.json`). Tests use temp directories and clean environment overrides in `afterEach`; do not depend on a real network/service for routine tests.
- `PREVIEW_IS_API_KEY` is required for live `exploit_search`, not for the test suite (tests set a dummy key). The Pi install's `ast_grep` tool requires the external `ast-grep` binary; it is not a package source file here.
- Casefile PoC host execution is operator-gated by `PI_POC_ALLOW_LOCAL`; its tests set `PI_POC_ALLOW_LOCAL=1` and `PI_POC_FORCE_LOCAL=1` for hermetic local runs. Do not weaken the sandbox/evidence confirmation gates to make a test pass. In Pi tool schemas, prefer `Type.String({ enum: [...] })` over literal unions: providers may drop optional `anyOf` fields (`packages/pi-casefile/src/index.ts`).
- `.casefile/`, `.scratchpad/`, `.pi/`, and `bench/results/latest.json` are local/generated and ignored; `bench/results/baseline.json` is tracked evidence. The ignored `.npmrc` may contain local npm auth: never print or commit it.
- Releases are a separate manual CI workflow; `bun run version:patch`/`version:minor`/`version:major` update all workspace versions and the lockfile, and `bun run publish:all` publishes to npm. Do not run publishing as a verification step.
