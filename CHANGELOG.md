# Changelog

All notable changes to TRISHUL are documented here. This project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Target-file input with live/dead separation, impact categorisation,
  categorised report links, and offline recommendations.
- Case-study documentation and support policy.

### Changed

- CodeQL action pin updated (init/autobuild/analyze together, so the
  three steps stay on one version).

## [2.0.2] - 2026-11-29

### Added

- Lint gate in CI, Makefile (`test`/`lint` targets), pull-request
  template, and an FAQ/troubleshooting section in the README.

## [2.0.0] - 2026-11-03

### Added

- Authorised-scope security testing platform: eight-stage pipeline
  over httpx, nuclei, ffuf, and nmap, with evidence-backed reporting
  and a live dashboard.
