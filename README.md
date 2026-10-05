<div align="center">

# Pi Pentest

**Security tooling for the Pi agent** — casefile tracking, web search, exploit-technique intelligence, code search, and todos.

[![release](https://img.shields.io/github/v/release/LaansDole/pi-pentest?style=flat-square&label=release&color=2ea44f)](https://github.com/LaansDole/pi-pentest/releases/latest)
[![downloads](https://img.shields.io/github/downloads/LaansDole/pi-pentest/total?style=flat-square&label=downloads&color=4c9aff)](https://github.com/LaansDole/pi-pentest/releases)
[![License: MIT](https://img.shields.io/github/license/LaansDole/pi-pentest?style=flat-square&color=blueviolet)](LICENSE)

</div>

## What it is

Pi Pentest turns the Pi agent into a security researcher: a case ledger with enforced gates, real exploit-technique grounding, web lookup, fast code search, and a pipeline that keeps findings honest. This fork continues the archived [pi-xpi upstream](https://github.com/xaccefy/pi-xpi).

- **Casefile** — hypothesis → investigating → confirmed → reported, with gates at every step
- **Machine-owned PoC gates** — zero exit is necessary but never proof: direct-response findings require nonce-bound body evidence plus a DNS-pinned, conclusive `target_only` replay against an operator-approved control; reflection-capable requests can add a harness-generated target-only canary; only the main agent may make the semantic decision and commit phase 2
- **Exploit chains** — `ChainSuggest` surfaces combinations the model missed
- **Coverage matrix** — machine-checkable "we tested everything" claims
- **Code search** — structural AST search (ast-grep) for sinks and call chains, plus built-in grep/find for text

## Install

Works on **Pi Agent** and its fork **OMP** (`@oh-my-pi/pi-coding-agent`). One manifest serves both: OMP reads the same `pi` extension field, the Agent Plugins `plugin.json` for skills, and the `task` tool spawns the specialist agents.

```bash
./install.sh            # auto-detects pi or omp in PATH
./install.sh --pi       # force Pi  (installs pi-subagents + optional ast-grep structural search)
./install.sh --pi --no-subagents  # minimal Pi install; use /pentest lite because swarm dispatch is unavailable
./install.sh --omp      # force OMP (copies agents/*.md to ~/.omp/agent/agents)
```

Or install straight from GitHub — no npm registry needed. The extensions ship
pre-bundled (self-contained), so every channel below works without publishing:

```bash
# GitHub source (tracks main), on OMP
omp install github:LaansDole/pi-pentest

# Pinned release tarball (OMP or any npm client)
omp install https://github.com/LaansDole/pi-pentest/releases/download/v0.9.5/laansdole-pi-pentest-0.9.5.tgz

# OMP marketplace
omp plugin marketplace add LaansDole/pi-pentest
omp plugin install pi-pentest@laansdole
```

For Pi Agent, or for a hacking/dev checkout on either host, clone the repo and run
`./install.sh` as shown above. Not yet published to npm — use the GitHub channels.

Set `PREVIEW_IS_API_KEY` for `exploit_search` (see [docs/guide.md](docs/guide.md)).

## Quick start

`/pentest` flips the agent into **offensive (XP) mode** — a disciplined attacker workflow backed by the casefile gates. Run it again to flip back.

| Command | Does | Reach for it when |
|---------|------|-------------------|
| `/pentest` | toggle swarm/off | quick on/off |
| `/pentest swarm` | bounded multi-agent pipeline | broad audits, several targets |
| `/pentest lite` | single agent, no dispatch | CTFs, focused reviews, one target |
| `/pentest off` | exit to normal dev | done hacking |
| `/pentest -h` | list skills + modes (no toggle) | unsure which skill fits |

Swarm dispatches four specialists — `auditor`, `tracer`, `skeptic`, `chain` — through pi-subagents on Pi or the native `task` tool on OMP. Validation, patching, reporting, and `ConfirmFinding` always stay with the main agent.

Full tool reference, configuration, and pipeline docs: **[docs/guide.md](docs/guide.md)**.

## Skills

Three security-review skills ship with the plugin; the agent auto-loads the one that fits the task. Run `/pentest -h` for this list in-session.

| Skill | What it covers | Use it when |
|-------|----------------|-------------|
| `web-pentest` | Live web-target methodology: recon, auth, per-class attacks, confirmation, evasion, reporting (per-class files under `classes/`) | Probing a sanctioned live web app for vulnerabilities |
| `casefile` | Durable investigation ledger: cases, evidence, honest-PoC gates, exploit chains, reports | Tracking findings and leads across turns — bug bounty, CTF, audit |
| `cyberwf` | Bounded swarm discovery pipeline coordinating the `auditor` / `tracer` / `skeptic` / `chain` subagents | `/pentest swarm` or a broad parallel audit; prefer `casefile` or `/pentest lite` for one target |

## Packages

Workspace packages in this repo — not yet published to npm; install via the GitHub channels above.

| Package | Workspace |
|---------|-----------|
| Umbrella | `@laansdole/pi-pentest` (repo root) |
| Case ledger | [`@laansdole/pi-casefile`](packages/pi-casefile) |
| Web lookup + exploit search | [`@laansdole/pi-webxp`](packages/pi-webxp) |
| Todos | [`@laansdole/pi-xtodo`](packages/pi-xtodo) |

## Develop

```bash
bun install
bun test --isolate
bun run typecheck
```
