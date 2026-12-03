# Changelog

All notable changes to `hestiacp-toolkit` are documented in this file.

## [1.1.0] - 2026-12-03

### Added
- Hardened `install.sh` with non-root test sandbox overrides (`HESTIA_INSTALL_ALLOW_NONROOT=1`, strictly ignored under UID 0), explicit `ensure_dir_0700` directory creation, and safer cron/tar schedule handling.
- Added fail-closed exit codes (`127` missing binary, `126` non-executable) when `v-verify-backups` is unavailable during `v-restic-manager --run-daily`.
- Expanded `tests/run-tests.sh` to 7 suites (refusing UID 0 test runs and covering non-root installer sandboxes and `v-verify-backups` missing/non-executable error paths).
- Updated 8 operational manuals under `AI/knowledge/` (`01`, `04`, `06`, `10`, `11`, `12`, `14`, `16`) to align paths, PHP tuning, Fail2Ban, Nginx templates, backups, CLI flags, Dovecot, and extended tools.

## [1.0.0] - 2026-12-03

### Added
- Rebranded and transferred from `hestiacp-useful-tools` to `webxtekstudio/hestiacp-toolkit` while preserving backwards-compatible on-host paths (`/var/backups/hestiacp-useful-tools` and `/etc/hestiacp-useful-tools.conf`).
- Verified baseline targeting **HestiaCP `1.10.10`** across Debian (`12`, `13`) and Ubuntu (`22.04`, `24.04`, `26.04`).
- 12 production CLI modules including `v-harden-server` (6-pillar hardening + cron self-heal), 70-check `v-security-audit`, `v-verify-backups`, `v-restic-manager`, `v-prune-backups`, `v-system-report`, `v-mail-forward-policy`, `v-optimize-fail2ban`, `v-optimize-logrotate`, `v-patch-nginx-txt-nocache`, `v-github-mirror`, `v-fix-web-permissions`, `v-clean-garbage`, and `v-add-exim-limit`.
- 3 server optimization guides (`mariadb_optimize`, `php_optimize`, `swap_setup`) and 16 curated `AI/knowledge/` operational manuals.
- Companion AI Control Plane documentation linking [webxtekstudio/hestiacp-mcp](https://github.com/webxtekstudio/hestiacp-mcp), Obsidian CRT vector architecture diagrams (`docs/assets/toolkit-architecture.svg`, `docs/assets/hardening-backup-flow.svg`), MIT `LICENSE`, and `SECURITY.md`.
