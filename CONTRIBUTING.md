# Contributing to Open ParaLink

Work from a clean checkout. Use a topic branch, explain the problem and propose a focused change. Keep the existing public controller interface and configuration format compatible unless a migration is documented. Prefer readable names, small functions, descriptive docstrings and comments explaining why an invariant exists. Avoid unrelated formatting changes.

Run `python3 -m unittest discover -s tests -v` and `python3 -m compileall -q .`. Some root-only fixtures skip for ordinary users. Run the full root suite and kernel lab **only in a disposable VM or hosted runner**, not a machine with valuable data. Review code before granting root access. Do not use a self-hosted runner for untrusted contributions.

Never commit credentials, private OpenVPN files, runtime configuration, personal logs or diagnostic dumps. Test with synthetic profiles and local endpoints. Treat changes to root helpers, firewall, process ownership and update hooks as security-sensitive; include negative tests. A passing test is not a security certification.

Contributions must be compatible with GPL-3.0-or-later. By contributing, you agree to license your contribution under the project's licence. Discuss major feature changes before implementation. See [DEVELOPER-GUIDE.txt](DEVELOPER-GUIDE.txt) and [SECURITY.md](SECURITY.md).
