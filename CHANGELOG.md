# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-16

Released as `v0.2.0`.

### Changed

- Configuration structs carry `toml` tags instead of `yaml` tags, so services load them from TOML files with `github.com/luminyra/codec/toml` and `conf`. YAML configuration files no longer fill them. The README examples use TOML.

## [0.1.0] - 2026-12-14

Released as `v0.1.0`.

### Added

- `Store` holds certificate and key pairs from PEM files or memory, selects by server name with exact and `*.` wildcard matching and a default, and prefers the certificate whose algorithm the client supports. `GetCertificate` and `GetClientCertificate` plug into `tls.Config`.
- `Bundle` holds certificate authorities from PEM files or memory, optionally in addition to the system roots.
- `Run` and `Reload` on both pick up renewed files, including Kubernetes secret swaps, and keep the last good set when the new material is missing, half written or mismatched.
- `ServerTLS` and `ClientTLS` build TLS and mutual TLS configurations whose certificates and authorities reload.
- `Certificates` lists what is loaded with names and expiry, and certificates close to expiry are reported to `OnExpiring` or the log.
- `NewCA`, `CA.Issue` and `CA.Intermediate` create certificates in memory for tests and local runs.
- `Config` and `BundleConfig` carry `env`, `json` and `yaml` tags and a `Validate` method.
