# Changelog

All notable user-visible changes are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

Releases are cut from this file: move entries from `Unreleased` into a new
`## [X.Y.Z] - YYYY-MM-DD` section and push the tag `vX.Y.Z`. That publishes a
GitHub release whose notes are that section (see `docs/build.md`).

## [Unreleased]

### Fixed

- sslscan 2.x results were ignored: its XML (`<ssltest>` / `<protocol>`)
  was not parsed, so legacy protocols (SSLv2/3, TLS 1.0/1.1), Heartbleed and
  the accepted-cipher count were never reported. Both the 2.x and the older
  schema are parsed now.

### Changed

- Go toolchain updated from 1.23 to 1.27 (build image, CI, `go.mod`). This
  clears the standard library `net` advisories that affected 1.23 builds.
- CI and release pipelines moved from Woodpecker to GitHub Actions.
  Release notes are now taken from this changelog.

## [0.2.0]

Baseline version at the time the changelog was introduced.
