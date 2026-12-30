# Data Broker Kit

[![CI](https://github.com/ryanbaumann/data-broker-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/ryanbaumann/data-broker-kit/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-v1.0.0-0f4c81)
![Python](https://img.shields.io/badge/python-3.9%2B%20%7C%200%20deps-0f4c81)
![License](https://img.shields.io/badge/license-MIT-475569)

<img src="docs/architecture-overview.png" alt="Data Broker Kit: remove exposed broker data and lock down your accounts" width="1255" height="615">

Alerts from Google "Results about you", 1Password, or broker spam make it obvious that your home address, phone number, relatives, and old emails are exposed across dozens of US people-search sites. Knowing the listings exist is only the first step. With modern AI, attackers don't have to pick targets by hand anymore: they can scrape those public profiles at scale to write convincing spear-phishing, clone a family member's voice, answer knowledge-based security checks, and hijack phone numbers or accounts.

**Data Broker Kit** (`v1.0.0`) is a set of local workflow tools to help you organize taking that exposed data down and managing your own privacy and account security, without paying hundreds of dollars a year to a subscription removal service. It pairs an Antigravity plugin and coding-agent skill (with built-in guardrails and plain-English review before each step) with a zero-dependency Python 3.9+ CLI and static local checklists (`checklist.html` for yourself, or plain-text `packet.txt` for a parent or spouse). Your personal data stays in a local vault on your machine, every credit freeze, CA DROP window, and relisting is tracked in plain sight, and every action you take stays in your hands.

> **Disclaimer:** Data Broker Kit provides self-service workflow tools under the MIT License ("AS IS", without warranty of any kind). It is not legal, financial, or security advice, and it does not guarantee data removal or prevent security incidents. Every action taken (including verifying residency, statutory eligibility, recipients, notice accuracy, and account changes) is solely on the user at all times.

## Start Here

### Any Coding Agent (No Terminal Required)

Paste this prompt into **Antigravity**, **Claude Code**, **OpenAI Codex**, or any other coding agent:

> "Follow the setup instructions at `https://github.com/ryanbaumann/data-broker-kit` to walk me through setting up personal data-broker removal safely."

The agent asks who you're setting up (`Yourself`, `A parent or spouse`, or `A child under 18`), your US state, whether you want to sprint now or pace actions as **one short calendar reminder per day**, and one upfront approval. From there it sets up your tracker, runs read-only browser lookups across top people-search sites to pre-populate your live exposure dashboard, opens `checklist.html` in your real web browser, and walks you through every remaining opt-out with direct clickable links. If you connect an email or calendar skill, your agent can also send confirmed opt-out emails after you approve the `To:`/`Subject:` list, sync strictly PII-free daily reminders to your calendar, and watch your inbox for new data-breach notifications or broker replies over time.

### Using Antigravity? Install the Plugin

If you're using **Google Antigravity**, you can skip cloning the repo and install the self-contained plugin (which bundles the skill, vault safety rules, and Python CLI) directly from the Marketplace:

- **Antigravity App:** [Open Data Broker Kit in Antigravity](antigravity://plugin/data-broker-kit?marketplace=antigravity-plugins-partners) (or browse the [Antigravity Marketplace](https://antigravity.google/docs/marketplace/?plugin=data-broker-kit#browse-marketplace-plugins))
- **Antigravity CLI:** `agy plugin install data-broker-kit@antigravity-plugins-partners` *(or from a local clone: `agy plugin install ./plugins/data-broker-kit`)*

### Standalone CLI (Python 3.9+, Zero Dependencies)

```bash
git clone https://github.com/ryanbaumann/data-broker-kit.git && cd data-broker-kit
python3 data_broker_kit.py init --vault self --state <XX>
python3 data_broker_kit.py status --vault self --due
```

Replace `<XX>` with your 2-letter US state (use `py -3` on Windows PowerShell). Open the printed `checklist.html`, send notices manually from your contact alias, and save progress with `record`. Full commands, family/minor setup recipes, and US state tiers live in [`docs/cli-and-personas.md`](docs/cli-and-personas.md).

## What the Local Dashboard Looks Like

Running `init` or `render` generates a static, zero-JavaScript exposure dashboard (`checklist.html`) locally on your machine. It puts your urgent problems, confirmed live profiles, and overall removal coverage up front; clicking any row expands the exact removal notice, portal links, and CLI command to record progress:

<img src="docs/checklist-preview.png" alt="Real zero-JS Exposure Dashboard rendered from synthetic mock data" width="1160" height="822">

*Real zero-JS `checklist.html` rendered from synthetic mock data (`Alex Rivera`, `alex.privacy@example.com`, Sacramento, CA). Click any row to expand notices and commands.*

## FAQ

### Why use this instead of paying for Incogni, DeleteMe, Optery, or Aura?

Paid removal services charge roughly \$100 to \$300+ a year per person (and more for a family) to run opt-out requests with limited visibility, while asking you to hand your personal info to yet another vendor. Some services still require you to handle CAPTCHA or SMS-gated sites on your own.

Data Broker Kit is free, open-source, and local-first. You see every broker, every statutory deadline, and every notice you send. You can run separate isolated vaults for a parent, spouse, or child on the same workflow without paying recurring subscriptions.

### Does this replace 1Password or Google "Results about you"?

No. It picks up where those alerts stop. Google "Results about you" and password-manager alerts tell you *where* your info is exposed; Data Broker Kit helps you take those broker listings down, freeze your credit files, and catch relistings over time. Its optional [`docs/security-hardening-guide.md`](docs/security-hardening-guide.md) points you to a strong password manager, passkeys, MFA, and a carrier port-out lock as complementary next steps.

### Can I use this without an AI coding agent?

Yes. The CLI runs standalone on Python 3.9+ with zero third-party packages. The coding-agent skill is optional for guided setup and read-only adult profile discovery.

### Why doesn't it auto-submit web forms with a headless browser?

Consumer people-search sites sit behind Cloudflare Turnstile, DataDome, reCAPTCHA, and SMS verification. Headless scrapers break constantly on those walls. Data Broker Kit batches umbrella emails, defers back-end brokers covered by CA DROP, and gives you a fast zero-JS checklist for the remaining manual opt-outs.

## Security Model & Upfront Disclosures

Data Broker Kit controls what text enters each notice and which broker domain each notice targets. **Your manual check before clicking Send, plus verifying the `From:` address, is always the final security gate.**

- **Three execution modes (pick your comfort level):**
  - **Ask-First Agent Mode (Default, Easiest):** One upfront plain-English consent covers setup, read-only browser lookups, batch recording, and opening your dashboard in your real browser. Routine tracking commands (`status`, `record`, `update`, `alert`, and `render` for HTML/TXT/calendar schedules) never print `subject.json` PII to stdout; only `render --format email-queue` outputs opt-out notices when you ask your agent to preview and send confirmed emails. Sending broker emails always requires explicit approval after previewing exact verified `To:`, `Subject:`, and `From:`.
  - **Ongoing Monitoring & Calendar Pacing (Optional):** Sync strictly PII-free 1-a-day reminders (`action-schedule.ics` or connected calendar skill) and schedule read-only inbox scans for new data-breach notifications and broker replies (email bodies are treated as untrusted data; links are never auto-clicked).
  - **Strict Isolated / Standalone CLI Mode (Optional):** If you want OS-level vault read denial or zero PII in chat, apply a profile from [`host-configs/`](host-configs/), run the 5-second canary test in [`host-configs/verify-isolation.md`](host-configs/verify-isolation.md), and run `data_broker_kit.py` yourself in a terminal.
- **Host read-denial limits:** On any computer where an AI agent has shell access without OS read denial, assume a compromised agent can read your user files (including `~/.local/share/data-broker-kit/` or `%LOCALAPPDATA%\data-broker-kit\`). Tool-level `Read` denies don't stop an unrestricted shell (`Bash`), and legacy Codex `workspace-write` doesn't block reads outside the workspace.
- **Why there's no co-located SHA-256 pin:** Anyone who can alter `data/brokers.bundled.json` can alter a hash file beside it. Real integrity comes from signed Git tags, `last_verified` staleness warnings, and checking each `To:` address before sending.
- **Disclosed residual risks:** (1) Copying notice text writes PII to clipboard managers and iCloud Universal Clipboard; (2) sharing `full_name`, `city`, and `contact_alias` in guided chat setup or optional adult recon sends those fields to LLM and search providers (never share SSN, DOB, passwords, or IDs; minor recon is disabled); (3) manual `site:` links send `full_name` and `city` to your search engine; (4) unencrypted transfer of remote `packet.txt` exposes its text (use E2EE or co-present mode); (5) POSIX `chmod 0600` doesn't set Windows ACLs. Brokers and email providers also receive every notice you send, `export --include-subject` writes plaintext, and non-Time Machine backups are not excluded automatically.

## Go Further

- **[CLI Reference, Personas & US Jurisdictions](docs/cli-and-personas.md):** All 6 commands, local vault architecture, Assisted Adult & Minor recipes, federal freezes, state tiers, and opt-in adult recon.
- **[Personal Security Hardening Guide](docs/security-hardening-guide.md):** Password managers (NIST SP 800-63B-4), passkeys and two FIDO2 hardware keys, TOTP over SMS, carrier port-out locks, email aliases, IRS IP PIN, `ssa.gov`, USPS Informed Delivery, and family voice-cloning defense.
- **[Host Isolation Guides & 5-Second Canary Test](host-configs/verify-isolation.md):** Antigravity, Claude Code, and Codex isolation configs.
- **Local verification:** Run `python3 -m unittest discover -s tests -v`.

## License & Data Provenance

MIT License for code and templates ([`LICENSE`](LICENSE)). Bundled entries in `data/brokers.bundled.json` and `data/jurisdictions.json` come only from Public Domain (CA CPPA / `.gov`), CC0 1.0 (`datenanfragen/data`), MIT (`thumpersecure/opt-out-manual-2026`), and direct first-party privacy pages. CC BY-NC-SA directories (`yaelwrites/BADBOOL`, `optery-data-brokers-directory`) are never bundled and are referenced only for human readers.
