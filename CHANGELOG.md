# Changelog

## 2.5.1 — Shutdown reliability candidate

- Drain per-slot health probes after lowering the peer and before stopping the daemon.
- Durable, bounded root-only shutdown journal and a user-side incomplete-quit marker.
- Wait for GUI network and performance workers; show high-level shutdown progress.
- Extend graceful application termination to ten seconds; retain PID and namespace checks.
- Preserve the GitHub restricted-checkout test fix.
- Reported Fedora hard freeze remains unexplained; real desktop validation pending.

## 2.5 — Private beta candidate

- Default privacy-safe diagnostic summaries, with explicit raw-report view and mode-0600 atomic file export.
- GitHub Actions regression, offscreen Qt, local kernel guard and distribution package workflows.
- Beta installation, feedback and release documentation; structured issue templates.
- Retain the existing namespace and firewalld architecture. No UFW replacement or provider account integration.
- Build/runtime qualification remains separate; see RELEASE-TESTS.txt.

## 2.4 — Portability candidate

OpenVPN 2.6/2.7 compatibility, Secret Service, DEB packaging and RPM/Arch recipes.

## 2.3 — Security review

Guard verification, startup ordering, private file handling, developer documentation.

## 2.2 — Rebranding

Open ParaLink name, GPL-3.0-or-later and migration from VPN Applications.

Earlier history: [HISTORY.txt](HISTORY.txt).
