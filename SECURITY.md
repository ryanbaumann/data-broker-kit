# Security Policy

## Report a Vulnerability

Do not open a public GitHub issue for a security bug.

1. Open a private security advisory at `https://github.com/ryanbaumann/data-broker-kit/security/advisories/new`.
2. Describe the affected file, the reproduction steps, and the expected impact.
3. Exclude real personal data from all reports and examples.

Maintainers review private advisories and respond with next steps.

## In-Scope Components

Report security defects in the following components:

- `data_broker_kit.py` CLI parsing, state transitions, and atomic file writes.
- `templates/checklist.html.tmpl` and `templates/packet.txt.tmpl` output escaping, CSP headers, and zero-JS rules.
- URL validation, email domain checks, and `mailto:` header injection guards.
- Data loss prevention (DLP) filters and schema allowlists.
- Path-jail checks for `.git`, symlinks, and cloud-sync folders.
- POSIX file permission checks (`0700` vault directories and `0600` files).

## Out-of-Scope Issues

The following issues are outside the security boundary of this project:

- A compromised AI agent or shell running under your OS user account when the host does not enforce OS-level read denial.
- Changes to third-party broker websites, opt-out forms, or email addresses.
- Windows filesystem ACL enforcement beyond POSIX `chmod 0600` semantics.
- Clipboard managers or cloud clipboard sync when you copy notice text manually.

See `README.md` and `host-configs/verify-isolation.md` for full threat-model disclosures.
