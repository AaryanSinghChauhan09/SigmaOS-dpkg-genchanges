# Changelog

## Unreleased

### Changed

- faithful port of dpkg-genchanges 1.22.6: full option dispatch, changelog parsing via sigmaos-dpkg-parsechangelog, substvars/vendor hooks, per-type field transfer, 75 differential scenarios byte-identical vs reference

### Added

- ship changelog.Debian.gz in .deb payload (2026-12-20, `4713a29`)
- add .deb packaging for the SigmaOS Debian overlay (2026-12-20, `240debf`)
- Add AGENTS.md, component CI, generated agent status (2026-12-09, `71ceac7`)

### Fixed

- strip ELF payload and repair changelog test (2026-12-20, `2dfcc28`)
- reference common-licenses/GPL-3 in copyright (2026-12-20, `f33a212`)
- --help prints usage to stdout and exits 0 (2026-12-14, `d73caa5`)

### Changed

- 'source' arch sorts first in Architecture field (2026-12-09, `e497519`)
- debian/files authoritative list + .buildinfo + .dsc-driven source files (2026-12-09, `8b6acd2`)
- real dpkg-genchanges CLI + --build/source-artifact support (2026-12-09, `a81f06d`)
- dpkg-genchanges: .changes generator (deb-changes(5) spec) (2026-12-09, `972267b`)
