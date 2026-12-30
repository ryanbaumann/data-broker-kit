# CLI Reference, Personas & US Jurisdiction Scope

This reference covers the full 6-command CLI, vault structure, persona setup recipes, US federal and state rules, and optional adult recon workflow for `data-broker-kit`.

## 6-Command Human CLI

Run every command in your own terminal. Do not let an AI agent run them against your vault.

- **macOS and Linux:** Use `python3`. Default vault path: `~/.local/share/data-broker-kit/vaults/<handle>/`.
- **Windows (PowerShell):** Use `py -3`. Default vault path: `%LOCALAPPDATA%\data-broker-kit\vaults\<handle>\`.
- **Custom vault location:** Set `DATA_BROKER_KIT_HOME` to an absolute path outside the repository and outside cloud-sync folders (`CloudStorage`, `Mobile Documents`, `.dropbox`, `.stfolder`, `%OneDrive%`).

| Command | Purpose | Key Flags |
| :--- | :--- | :--- |
| `init` | Create a vault, seed items, and render files | `--vault <handle>`, `--subject-type`, `--state <XX>`, `--cadence-days <n>` |
| `status` | Print redacted due items and warnings (zero PII) | `--vault <handle>`, `--due`, `--limit <n>`, `--json` |
| `record` | Save status updates, blockers, or profile URLs | `--vault <handle>`, `--item <id>` / `--ids 1,2` / `--broker <slug>`, `--status`, `--url-file -` |
| `render` | Generate `checklist.html`, `packet.txt`, and `reminder.ics` | `--vault <handle>`, `--format html\|txt`, `--due-only` |
| `update` | Change cadence, state, minor age band, or graduate vault | `--vault <handle>`, `--state <XX> --confirm-residency`, `--minor-age-band`, `--graduate-to-adult` |
| `export` | Write a safe JSON or CSV backup | `--vault <handle>`, `--out <path>`, `--format json\|csv`, `--include-subject` |

### Local Vault Split and Zero-SSN Design

Each vault separates personal contact details from tracking metadata:

- **`subject.json` (`0600`):** Stores only allowlisted contact fields (`full_name`, `city`, `contact_alias` for adults; `guardian_name`, `guardian_contact_email`, `city` for minors).
- **`tracker.db` (SQLite WAL):** Stores non-PII workflow state (`vault_meta`, `items`, `item_profiles`, `events`). `vault_meta.state_code` is the single source of truth for state rules.
- **Zero sensitive IDs:** No SSN, DOB, driver's license, passport, freeze PIN, or bank account field exists anywhere. Write-time DLP rejects sensitive ID patterns and secret tokens before saving. Never enter credit cards, SSN, DOB, or government IDs on people-search broker forms or in chat or vaults. Official credit bureaus (Equifax, Experian, TransUnion, Innovis, ChexSystems, NCTUE) require SSN and DOB only on each bureau's own official `.com` website.

### Output, Path Jail, and Backup Protections

- **Zero-JS HTML:** `checklist.html` contains zero `<script>` tags, escapes all interpolated text, enforces a strict Content Security Policy, and validates `https://` links. Notice bodies stay inside `<textarea readonly>` elements and never appear in URLs.
- **Atomic writes and path jail:** `render` and `export` write atomically through `0600` temp files (with `O_BINARY` on Windows to preserve exact RFC 5545 `CRLF` endings) and refuse symlink targets. Every command refuses vault or export paths inside `.git` trees or cloud-sync folders.
- **Backup hygiene:** On macOS, `init` applies `com_apple_backup_excludeItem` to keep vault PII out of Time Machine. It omits `CACHEDIR.TAG` so disk cleaners do not delete your tracker. Use `export` for manual backups.

## Persona Setup Recipes

### Self
Seeds federal credit freezes, CA DROP (if in `CA`), and bundled US data brokers. Generates a zero-JS `checklist.html` and a PII-free recurring `reminder.ics`.
```bash
python3 data_broker_kit.py init --vault self --state <XX>
```

### Assisted Adult (Dad or Spouse)
Uses a separate vault and a separate contact alias. Never send an assisted adult's notice from the helper's email address.
- **Co-Present mode:** Generates a Copy-Only `checklist.html` with `mailto:` links removed. The subject signs into their own email alias in a clean browser profile.
- **Remote mode:** Run `python3 data_broker_kit.py render --vault <handle> --format txt --due-only` to generate `packet.txt` with `#<item_id>` markers. Transfer `packet.txt` over an end-to-end encrypted channel.
```bash
python3 data_broker_kit.py init --vault dad --subject-type assisted_adult --assisted-mode co_present --state TX
# For remote plain-text packets, use: --assisted-mode remote_txt
```

### Minor (`under_13`, `13_to_15`, `16_to_17`)
Uses strict anti-seeding by default. `init` seeds zero broker rows and stores zero child name, email, or birthday. It seeds only age-appropriate offline parent tasks (`<16`: FCRA Protected Consumer Freeze; `16_to_17`: teen credit check and freeze guidance; Google "Results about you"; scrub parents first). AI recon and `site:` links stay disabled.

If a parent manually spots a live listing, run `record --vault <minor> --broker <slug> --status todo` to add that broker without storing a name-bearing URL (then paste the URL directly into the broker's opt-out form), or use `--url-file -` only when the URL contains no child name. Rendered Guardian Deletion Notices include `[INSERT MINOR'S FULL NAME BEFORE SENDING]`. Set `band_review_month` (`YYYY-MM`, never exact birthday) to trigger reminders for `update --minor-age-band` and `update --graduate-to-adult`.
```bash
python3 data_broker_kit.py init --vault kid --subject-type minor --minor-age-band under_13 --band-review-month 2027-12 --state CA
```

## US Jurisdiction Scope

### Federal Baseline (One-Time Offline Checklist)

- **Nationwide Credit Bureaus (`15 U.S.C. § 1681c-1(i)`):** Free security freezes at Equifax, Experian, and TransUnion, plus free Protected Consumer Freezes for minors under 16 (`15 U.S.C. § 1681c-1(j)`).
- **Specialty Bureaus:** Free freezes at Innovis, ChexSystems, and NCTUE.
- **National Opt-Outs and Tools:** `OptOutPrescreen.com` (`15 U.S.C. § 1681b(e)`), National Do Not Call (`donotcall.gov`), Google "Results about you", and browser Global Privacy Control (`Sec-GPC: 1`).

### V1 State Tiers (`data/jurisdictions.json`)

| State | Tier | Verified Statute and Window |
| :--- | :--- | :--- |
| **`CA`** | `ca_portal_and_broad` | CCPA/CPRA (`Cal. Civ. Code §§ 1798.105, 1798.120`, 45-day SLA, Publicly Available Information caveat) + CPPA DROP (`privacy.ca.gov/drop/`, `Cal. Civ. Code § 1798.99.86`): **90 days max** through `2026-12-31` (SB 362: 45d retrieval + 45d processing) and **60 days max** starting `2027-01-01` (AB 883: 30d retrieval + 30d processing). Never file an AG complaint against CPPA DROP. |
| **`UT`** | `opt_out_of_sale_only` | Utah Consumer Privacy Act (`Utah Code §§ 13-61-201(4)(b), 13-61-203`), **45-day SLA**, opt-out of sale only. |
| **`IA`** | `opt_out_of_sale_only` | Iowa Consumer Data Protection Act (`Iowa Code § 715D.3`), **90-day SLA**, opt-out of sale only. |
| **`NV`** | `opt_out_of_sale_only` | Nevada privacy statutes (`Nev. Rev. Stat. §§ 603A.345, 603A.346`), **60-day SLA**, opt-out of sale only. |
| **`DEFAULT`** | `voluntary_only` | Remaining 46 US states: Voluntary Suppression Request citing the broker's privacy policy, plus [NAAG](https://www.naag.org/find-my-ag/) and [FTC](https://reportfraud.ftc.gov/) links. Zero fabricated statutory claims. |

Every jurisdiction and broker entry carries a `last_verified` date. If an entry is older than 365 days or passes `next_change_date`, `status` and `render` print a staleness warning.

## Self-Contained Agent Skill Bundles (Antigravity, Claude Code, Codex)

Each skill directory bundles `SKILL.md`, the zero-dependency Python 3.9+ CLI (`scripts/data_broker_kit.py`, `scripts/data/`, `scripts/templates/`), and `references/` so it works standalone in any workspace without cloning the full repository:

- **Google Antigravity (Plugin):** `agy plugin install ./plugins/data-broker-kit` (or from the Marketplace once published).
- **Claude Code:** `cp -R .claude/skills/data-broker-kit ~/.claude/skills/` (or open this repository directly).
- **OpenAI Codex:** `cp -R .agents/skills/data-broker-kit ~/.agents/skills/` (or open this repository directly).

## Optional Strict Standalone / Isolated CLI Workflow

You do not need an AI agent to use `data-broker-kit`. If you want OS-level vault read denial or zero PII in chat:

1. Configure your host isolation profile from `host-configs/` (`antigravity.md`, `claude-settings.json`, or `codex-config.toml`) and run the 5-second canary test in `host-configs/verify-isolation.md`.
2. Run `python3 data_broker_kit.py status --vault <handle> --due --json` in your own terminal (outputs zero `subject.json` PII, including verified `opt_out_url` and `privacy_email`).
3. Update single items (`record --vault <handle> --item <id> --url-file -`) or apply atomic batches (`record --vault <handle> --batch-json -`), which automatically re-render `checklist.html`.
4. Open `checklist.html` directly in Chrome, Safari, or Edge (sandboxed IDE HTML preview panes block external `target="_blank"` links).

- **Search abstention:** Web search tools often return zero indexed matches for people-search directories, and some brokers block indexing. Never treat empty search results as proof of absence. Check the broker site directly (or use a read-only browser lookup) before recording `not_found` or `verified_absent`.
- **Relistings and verification links:** Click broker verification links within 24 hours before they expire. Even brokers covered by CA DROP can relist profiles within weeks. Keep the recurring `reminder.ics` cadence and import newly spotted URLs to trigger `relisted` priority automatically.

See `AGENTS.md`, `CLAUDE.md`, `.agents/skills/data-broker-kit/SKILL.md`, `.claude/skills/data-broker-kit/SKILL.md`, and `plugins/data-broker-kit/` for agent rules and bundled runtimes.
