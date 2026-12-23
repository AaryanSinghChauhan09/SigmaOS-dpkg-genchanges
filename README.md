# SigmaOS-dpkg-genchanges

dpkg-genchanges-compatible .changes file generator

- **Category:** system
- **Engine:** component
- **Language:** rust
- **Provides:** `dpkg-genchanges`, `sigmaos-dpkg-genchanges`

Part of the SigmaOS multi-repository component ecosystem.

## Build & Test

```sh
cargo build
cargo test
```

## Contract

This component declares its interface in `COMPONENT.toml`:

- `provides` — capabilities other components may depend on
- `depends_on` — component names this component requires

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).

## Packaging

`scripts/build-deb.sh` builds the binary with cargo and packs it as
`sigmaos-dpkg-genchanges_<ver>_<arch>.deb` via `dpkg-deb` for the SigmaOS Debian overlay
(`SigmaOS-pkgs-deb`, suite `trixie-sigmaos`). The binary
installs as `/usr/bin/sigmaos-dpkg-genchanges` — never the upstream archive name — so
it cannot collide with the corresponding Debian package.
`tests/build-deb.sh` verifies the package. Flags: `--debug`,
`--output=DIR`, `--version=VER` (default `0.1.0-1` from `Cargo.toml`).

## What's next

- Declared next milestone: --diffghz, signed changes, architecture mapping
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also
