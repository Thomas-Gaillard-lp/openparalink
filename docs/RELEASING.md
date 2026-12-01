# Build and release procedure

Keep the GitHub repository private for this beta. A private link alone grants no access; invite trusted collaborators. Recipients retain GPL redistribution rights. Personal private repository collaborators generally have write access. Never put secrets into source or workflow inputs.

1. Commit reviewed source to a topic branch. Run Regression and isolation tests on GitHub Actions. Root fixtures run only on disposable hosted runners. A failed or skipped kernel lab or Qt check is not a pass.
2. Manually run **Build beta packages** from the same commit/branch in Actions. It builds DEB + .run, simulates DEB dependencies in Debian 12/13 and Ubuntu 24.04 containers, builds RPM in Fedora, and builds Arch in an Arch container. Inspect results and artifact checksums. Container images and action version tags are mutable; record actual run and commit. Workflows request read-only repository access, never publish releases, and keep artifacts seven days. Private runner minutes/storage may be limited.
3. Verify artifacts and test packages on actual target VMs/desktops; package builds and metadata checks alone are not runtime qualification. If a job fails, fix the build and rerun before offering that binary. Do not claim compatibility on untested distributions.
4. Merge reviewed changes to main, rerun against the exact release commit, create tag v2.7.1 and a pre-release. Attach packages and checksum files, and link corresponding source at the tag. Provide known limitations and qualification status. The native packages are unsigned; do not imply signatures.
5. Invite trusted testers, share the release link, review bug reports, and make versioned maintenance fixes. Avoid auto-publishing binaries directly from arbitrary pushes.

Local builders: `python3 packaging/build-installer.py /tmp/Open-ParaLink-v2.7.1-Installer.run`; `bash packaging/build-deb.sh /tmp/deb-dist`; on Fedora `bash packaging/build-rpm.sh`; on Arch `bash packaging/build-arch.sh /tmp/arch-kit` as an ordinary user. See distribution prerequisites. The source layout is deliberately unchanged to keep upgrades reviewable.
