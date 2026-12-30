# Data Broker Kit Plugin for Antigravity

This self-contained Antigravity plugin bundles the `data-broker-kit` skill, always-on vault safety rules, and the zero-dependency Python 3.9+ CLI runtime (`scripts/data_broker_kit.py`, broker/jurisdiction data, and HTML/text templates) so anyone can pre-populate, pace, and monitor US data-broker removals without cloning a repo or touching a terminal.

## What Is Included

- **Skill (`skills/data-broker-kit/SKILL.md`):** Guides one-shot setup in plain English, runs read-only browser lookups on top people-search sites (adults only) to pre-populate your exposure dashboard, sends confirmed opt-out emails via your connected email skill after showing `To:`/`Subject:` for your approval, paces actions 1-a-day on your calendar, and supports recurring read-only inbox monitoring for new data breaches and broker replies.
- **Bundled Zero-Dependency Runtime (`skills/data-broker-kit/scripts/`):** Self-contained `data_broker_kit.py` (Python 3.9+ stdlib only, including atomic `--batch-json -`, PII-free `--pace-daily` `action-schedule.ics`, `--format email-queue`, `alert add|list|resolve`, and `update --subject-json -`), `data/brokers.bundled.json`, `data/jurisdictions.json`, `templates/checklist.html.tmpl`, and `templates/packet.txt.tmpl`.
- **Bundled References (`skills/data-broker-kit/references/`):** `security-hardening-guide.md` and `verify-isolation.md`.
- **Safety Rule (`rules/AGENTS.md`):** Enforces one upfront plain-English consent, mandatory confirmation before sending emails, zero web-form auto-submit or CAPTCHA bypass, zero raw vault file reads, zero SSN/DOB/password collection, and strict untrusted-data handling for web pages and emails.

## How It Works

1. Enable this plugin in Antigravity and start with a suggested prompt (for example: *"Walk me through setting up personal data-broker removal safely"*).
2. Answer one short setup message (including whether you want to sprint now or pace actions 1-a-day on your calendar) and say **Yes** or **LGTM**. The agent sets up your vault, runs read-only browser lookups, pre-populates your dashboard, and opens `checklist.html` in Chrome/Safari/Edge.
3. Review and approve any broker opt-out emails for your agent to send via your email skill, click through CAPTCHA/web forms yourself, and optionally enable recurring inbox checks for new data breaches and broker replies.

## Disclaimer

Data Broker Kit is a self-service workflow tool provided AS IS under the MIT License, not legal, financial, or security advice. It does not guarantee data removal or prevent security incidents. Every action taken (including verifying residency, eligibility, recipients, notice accuracy, and account changes) is solely on the user at all times.

Full documentation and source: https://github.com/ryanbaumann/data-broker-kit
