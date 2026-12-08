# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Keep new entries under `## [Unreleased]`; `bun run version:*` promotes that
section to the new version (with today's date) on release, and the GitHub Release
workflow lifts the matching section into the release notes.

## [Unreleased]

### Added

- `todo` `clear` accepts an optional `status` (e.g. `completed`) to drop only finished tasks, keeping ids monotonic and scrubbing their `blockedBy` links.

### Fixed

- Extensions load again on omp 19.4+, which no longer provides `@earendil-works/pi-tui`: tool renderers and the `/casefile` and `/todos` overlays now draw with built-in row objects that work in both omp and upstream Pi.

## [0.9.7] - 2026-10-05

### Added

- README `## Skills` table listing the `web-pentest`, `casefile`, and `cyberwf` skills with when to use each.
- `/pentest -h` (also `--help` / `help`) prints the modes plus the security-review skills and when each applies, without changing mode.
- This changelog, plus release wiring: `version:*` promotes `[Unreleased]`, and the GitHub Release workflow uses the version's section as the release notes.

## [0.9.5] - 2026-10-04

### Changed

- Renamed the offensive-mode command from `/xp` to `/pentest`, and glossed the mode toast for new users.
- Bump the OMP marketplace catalog in lockstep with the packages (now enforced in CI).

### Fixed

- undici bundles load on Bun 1.3.x again (restored the `markAsUncloneable` fallback in the committed `dist/`).

## [0.9.4] - 2026-10-04

### Added

- Self-contained bundled extensions under `dist/` so OMP marketplace installs work with no build step.
- OMP marketplace catalog plus GitHub source, release-tarball, and marketplace install channels.
- Structural AST code search via ast-grep (replacing fff).

### Changed

- Rebranded the fork to `@laansdole/pi-pentest`.

[Unreleased]: https://github.com/LaansDole/pi-pentest/compare/v0.9.7...HEAD
[0.9.7]: https://github.com/LaansDole/pi-pentest/compare/v0.9.5...v0.9.7
[0.9.5]: https://github.com/LaansDole/pi-pentest/compare/v0.9.4...v0.9.5
[0.9.4]: https://github.com/LaansDole/pi-pentest/releases/tag/v0.9.4
