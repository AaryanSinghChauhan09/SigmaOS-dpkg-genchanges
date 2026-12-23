# AGENTS.md — SigmaOS-dpkg-genchanges

Machine-readable rules for AI agents working in this repository.

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Rules

- Single `main` branch; feature branches only for work needing tests,
  merged after tests pass.
- No `unsafe` code (`#![forbid(unsafe_code)]`).
- No hardcoded secrets — env vars or secret manager only.
- GPL-3.0-or-later. SigmaOS identity only; no upstream project references.
- Docs live in the GitHub Wiki; keep `docs/` minimal staging content.
- Follow SOLID, DRY, KISS, YAGNI; fail-fast errors; secure defaults.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.

## Component notes

- Faithful port of `dpkg-genchanges` 1.22.6 (`dpkg-dev`): full perl argv
  regex-chain dispatch, `Dpkg::BuildTypes`, `Dpkg::Dist::Files`,
  `Dpkg::Checksums`, `Dpkg::Substvars`, `Dpkg::Package`,
  `Dpkg::Arch::debarch_list_parse`, `Dpkg::Changelog::Parse` plugin
  dispatch (`-F`, `changelog-format:` trailer detection in last 4096
  bytes), `field_transfer` with per-type allowed lists and `X[SBC]-`
  custom-field rules, maintainer overrides, `-D`/`-U`/`-V`/`-T`/`-O`,
  critical-field errors vs warnings, `Binary` line wrap at 980 chars,
  `$!`/ENOTTY=25 exit-status model.
- Depends on `sigmaos-dpkg-shlibs` (diagnostics, `info()`,
  `set_info_stderr`, `quiet_warnings`), `sigmaos-dpkg-architecture`,
  and `sigmaos-dpkg-parsechangelog` (pinned git revs in `Cargo.toml`).
- Differential-verified vs installed `dpkg-genchanges` 1.22.6: 75
  scenarios byte-identical across six fixture projects.

## Repository Skill

- Read `.agents/skills/sigmaos-dpkg-genchanges-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
