#!/usr/bin/env python3
"""Zero-dependency Python 3.9+ CLI for local-first US data-broker removal workflows."""
from __future__ import annotations

import argparse
import csv
import ctypes
import datetime
import html
import io
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import sqlite3
import string
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib import parse as urlparse
import uuid

APP_NAME = "data-broker-kit"
__version__ = "1.0.0"
CLI_NAME = "data_broker_kit.py"
HOME_ENV_VAR = "DATA_BROKER_KIT_HOME"
TODAY_ENV_VAR = "DATA_BROKER_KIT_TODAY"

REPO_ROOT = Path(__file__).resolve().parent
DATA_DIR = REPO_ROOT / "data"
TEMPLATES_DIR = REPO_ROOT / "templates"

HANDLE_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MONTH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}$")
DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
TLD_RE = re.compile(r"^[A-Za-z]{2,63}$")

VALID_US_STATES = frozenset(
    "AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO "
    "MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY "
    "DC AS GU MP PR VI".split()
)
VALID_SUBJECT_TYPES = ("self", "assisted_adult", "minor")
VALID_ASSISTED_MODES = ("co_present", "remote_txt")
VALID_MINOR_BANDS = ("under_13", "13_to_15", "16_to_17")
VALID_STATUSES = (
    "todo", "done", "not_found", "sent", "broker_confirmed",
    "verified_absent", "needs_human", "relisted",
)
VALID_BLOCKERS = ("captcha", "sms", "id_wall", "email_click", "manual_portal")
VALID_ALERT_KINDS = ("breach", "exposure_alert", "broker_reply", "relisting")
VALID_ALERT_STATUSES = ("open", "resolved")
MAX_ALERT_SOURCE_LENGTH = 80
MAX_ALERT_SUMMARY_LENGTH = 240
OPTIONAL_HARDENING_REMINDERS: Tuple[Tuple[str, str, str], ...] = (
    (
        "Passkeys & Password Manager Check",
        "https://haveibeenpwned.com/",
        "Optional security hardening: turn on passkeys or authenticator-app MFA on primary email and banks, and check for breached passwords.",
    ),
    (
        "Carrier Port-Out Lock (SIM-Swap Defense)",
        "https://www.fcc.gov/consumers/guides/cell-phone-fraud",
        "Optional security hardening: enable Number Lock / Wireless Account Lock / Account Takeover Protection with your mobile carrier.",
    ),
    (
        "IRS IP PIN & ssa.gov Account Lock",
        "https://www.irs.gov/identity-theft-fraud-scams/get-an-identity-protection-pin",
        "Optional security hardening: request an IRS Identity Protection PIN and claim your ssa.gov account.",
    ),
)
BROKER_CHANNELS = frozenset({"web_only", "email_broker", "umbrella_child"})
CHANNEL_SORT_ORDER = {"federal": 0, "state_portal": 1, "web_only": 2, "email_broker": 3, "umbrella_child": 4}
UMBRELLA_DISPLAY_NAMES = {
    "beenverified": "BeenVerified",
    "peoplefinders": "PeopleFinders",
    "peopleconnect": "PeopleConnect",
    "privaterecords": "PrivateRecords",
    "spokeo": "Spokeo",
}

ADULT_SUBJECT_KEYS = frozenset({"full_name", "city", "contact_alias"})
MINOR_SUBJECT_KEYS = frozenset({"guardian_name", "guardian_contact_email", "city"})
FORBIDDEN_SUBJECT_KEYS = frozenset({
    "ssn", "social_security", "social_security_number", "tin", "tax_id", "dob",
    "date_of_birth", "birthdate", "birth_date", "birthday", "driver_license",
    "drivers_license", "dl", "passport", "passport_number", "freeze_pin", "pin",
    "bank_account", "routing_number", "child_name", "minor_name", "child_email",
    "minor_email", "school", "school_name",
})

DLP_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("ssn_pattern", re.compile(r"(?<!\d)\d{3}[-\s]\d{2}[-\s]\d{4}(?!\d)")),
    ("ssn_context_9digit", re.compile(r"(?i)\b(?:ssn|social[\s_]*security|tin|tax[\s_]*id)[\s:#=-]*\d{9}\b")),
    (
        "forbidden_sensitive_kv",
        re.compile(
            r"(?i)\b(?:ssn|social[\s_]*security|tax[\s_]*id|dob|date[\s_]+of[\s_]+birth|birthdate|birth[\s_]+date|"
            r"driver[\s_]+license|driver'?s?[\s_]+license|passport|freeze[\s_]+pin|bank[\s_]+account|routing[\s_]+number)"
            r"(?:\s*[:=#]\s*|\s+-\s+)\S+"
        ),
    ),
    ("dob_date_pattern", re.compile(r"(?i)\b(?:dob|date[\s_]+of[\s_]+birth|birthdate|birth[\s_]+date)[\s:=#(]+\d{1,4}[-/]\d{1,2}[-/]\d{1,4}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("api_key_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")),
    ("github_token_ghp", re.compile(r"\bghp_[A-Za-z0-9]{20,}")),
    ("github_token_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{25,}")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.")),
)

MAILTO_FORBIDDEN_SUBSTRINGS = ("&bcc=", "&cc=", "&body=", "?bcc=", "?cc=", "?body=", "authuser=")
SYSTEM_SYMLINK_ROOTS = frozenset({"/tmp", "/var", "/etc", "/bin", "/sbin", "/lib", "/lib64"})
ONEDRIVE_ENV_VARS = ("OneDrive", "OneDriveCommercial", "OneDriveConsumer")

STATUS_ITEM_FIELDS = (
    "id", "broker_slug", "broker_name", "umbrella_group", "channel", "canonical_domain",
    "opt_out_url", "privacy_email", "requires_email_click", "drop_deferrable",
    "status", "blocker_code", "submitted_at", "due_at", "last_checked_at", "next_check_at",
    "is_overdue", "is_voluntary_followup", "active_profile_count",
)
CSV_EXPORT_FIELDS = STATUS_ITEM_FIELDS + ("confirmation_ref", "notes", "updated_at")
JSON_EXPORT_FIELDS = (
    "id", "broker_slug", "broker_name", "umbrella_group", "channel", "canonical_domain",
    "status", "blocker_code", "submitted_at", "due_at", "last_checked_at", "next_check_at",
    "is_overdue", "is_voluntary_followup", "confirmation_ref", "notes", "updated_at", "profiles",
)

DEFAULT_CADENCE_DAYS = 90
VOLUNTARY_FOLLOWUP_DAYS = 30
STALENESS_MAX_DAYS = 365
MAX_URL_LENGTH = 2048
MAX_URL_FILE_BYTES = 1024 * 1024
MAX_NOTES_LENGTH = 240
MAX_REF_LENGTH = 120
MAX_MAILTO_SUBJECT_LENGTH = 120
GUARDIAN_PLACEHOLDER = "[INSERT MINOR'S FULL NAME BEFORE SENDING]"
CA_DIRECT_LAW_NAME = "California Consumer Privacy Act (CCPA/CPRA)"
CA_DIRECT_CITATION = "Cal. Civ. Code §§ 1798.105, 1798.120"
STOP_RULES_LINES = (
    "People-search brokers: NEVER enter a credit card ($0.30 hold), SSN, DOB, or government ID; "
    "use privacy email or record needs_human --blocker id_wall.",
    "Official credit bureaus (Equifax, Experian, TransUnion, Innovis, ChexSystems, NCTUE): "
    "enter SSN/DOB ONLY directly on the bureau's official website, never in chat or in your vault.",
    "Scam defense: NEVER read one-time verification codes aloud to inbound callers; "
    "always check From: and To: before clicking Send.",
)
NAAG_URL = "https://www.naag.org/find-my-ag/"
FTC_REPORT_URL = "https://reportfraud.ftc.gov/"
DISCLAIMER_TEXT = (
    "Data Broker Kit is a self-service workflow tool provided AS IS under the MIT License, "
    "not legal, financial, or security advice. It does not guarantee data removal or prevent security incidents. "
    "Every action you take (including verifying residency, eligibility, recipients, notice accuracy, "
    "and account settings) is solely your responsibility at all times."
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS vault_meta (
    handle TEXT PRIMARY KEY, subject_type TEXT NOT NULL, assisted_mode TEXT,
    minor_age_band TEXT, band_review_month TEXT, state_code TEXT NOT NULL,
    residency_confirmed_at TEXT, consent_recorded_at TEXT, cadence_days INTEGER NOT NULL,
    ics_uid TEXT NOT NULL, archived_at TEXT
);
CREATE TABLE IF NOT EXISTS items (
    id INTEGER PRIMARY KEY AUTOINCREMENT, broker_slug TEXT NOT NULL UNIQUE,
    umbrella_group TEXT, channel TEXT NOT NULL, status TEXT NOT NULL, blocker_code TEXT,
    submitted_at TEXT, due_at TEXT, last_checked_at TEXT, next_check_at TEXT,
    confirmation_ref TEXT, notes TEXT, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS item_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    domain TEXT NOT NULL, profile_url TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL, last_seen_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, event_type TEXT NOT NULL,
    item_id INTEGER REFERENCES items(id) ON DELETE SET NULL, summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    summary TEXT NOT NULL,
    broker_slug TEXT,
    action_url TEXT,
    observed_at TEXT NOT NULL,
    status TEXT NOT NULL,
    resolved_at TEXT,
    updated_at TEXT NOT NULL
);
"""


class KitError(Exception):
    """Domain, validation, or security policy error."""

    def __init__(self, message: str, exit_code: int = 1) -> None:
        super().__init__(message)
        self.exit_code = exit_code


# ---------------------------------------------------------------------------
# Clock, Data Loaders & Warnings
# ---------------------------------------------------------------------------

def apply_secure_umask() -> None:
    if os.name != "nt":
        os.umask(0o077)


def get_today() -> datetime.date:
    raw = os.environ.get(TODAY_ENV_VAR)
    if raw is not None and raw.strip() != "":
        val = raw.strip()
        if not ISO_DATE_RE.match(val):
            raise KitError(f"{TODAY_ENV_VAR} must be formatted as YYYY-MM-DD.")
        try:
            return datetime.date.fromisoformat(val)
        except ValueError as exc:
            raise KitError(f"Invalid calendar date in {TODAY_ENV_VAR}.") from exc
    return datetime.date.today()


def get_now_utc_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_date(value: Optional[str]) -> Optional[datetime.date]:
    if not value:
        return None
    if not ISO_DATE_RE.match(value):
        raise KitError(f"Invalid ISO date value: {value!r}")
    return datetime.date.fromisoformat(value)


def validate_handle(handle: str) -> str:
    if not isinstance(handle, str) or not HANDLE_RE.match(handle):
        raise KitError("Invalid vault handle. Use 1-32 lowercase letters, digits, '_' or '-'.")
    return handle


def validate_state_code(state_code: str) -> str:
    norm = state_code.strip().upper()
    if norm not in VALID_US_STATES:
        raise KitError(f"Unsupported US state/territory code: {state_code!r}.")
    return norm


def validate_cadence_days(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1 or value > 3650:
        raise KitError("cadence_days must be an integer between 1 and 3650.")
    return value


def validate_month_str(value: str) -> str:
    norm = value.strip()
    if not MONTH_RE.match(norm):
        raise KitError("band_review_month must match YYYY-MM (never enter an exact birthday).")
    return norm


def load_jurisdictions() -> Dict[str, Dict[str, Any]]:
    path = DATA_DIR / "jurisdictions.json"
    if not path.is_file():
        raise KitError(f"Missing bundled data file: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "DEFAULT" not in data:
        raise KitError("Bundled jurisdictions.json is invalid or missing DEFAULT.")
    return data


def load_brokers() -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    path = DATA_DIR / "brokers.bundled.json"
    if not path.is_file():
        raise KitError(f"Missing bundled data file: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise KitError("Bundled brokers.bundled.json must be a JSON list.")
    by_slug: Dict[str, Dict[str, Any]] = {}
    for entry in data:
        slug = entry.get("slug")
        if not isinstance(slug, str) or not slug or slug in by_slug:
            raise KitError("Bundled brokers.bundled.json has missing or duplicate slug.")
        by_slug[slug] = entry
    return data, by_slug


def resolve_jurisdiction(jurisdictions: Dict[str, Dict[str, Any]], state_code: str) -> Dict[str, Any]:
    return jurisdictions.get(state_code, jurisdictions["DEFAULT"])


def compute_warnings(
    meta: Dict[str, Any],
    items: Sequence[Dict[str, Any]],
    brokers_by_slug: Dict[str, Dict[str, Any]],
    jurisdictions: Dict[str, Dict[str, Any]],
    today: datetime.date,
) -> List[str]:
    warnings: List[str] = []
    jur = resolve_jurisdiction(jurisdictions, meta["state_code"])

    jur_verified = parse_iso_date(jur.get("last_verified"))
    if jur_verified is not None and (today - jur_verified).days > STALENESS_MAX_DAYS:
        warnings.append(
            f"Jurisdiction rule for {jur['state_code']} was last verified on {jur['last_verified']} "
            f"(>{STALENESS_MAX_DAYS} days ago). Verify current law before sending notices."
        )
    next_change = parse_iso_date(jur.get("next_change_date"))
    if next_change is not None and next_change <= today:
        warnings.append(
            f"Jurisdiction rule for {jur['state_code']} had a scheduled law change on {jur['next_change_date']}. "
            "Check updated statutory timelines before sending notices."
        )

    stale_slugs = [
        it["broker_slug"]
        for it in items
        if (b := brokers_by_slug.get(it["broker_slug"]))
        and (bv := parse_iso_date(b.get("last_verified"))) is not None
        and (today - bv).days > STALENESS_MAX_DAYS
    ]
    if stale_slugs:
        preview = ", ".join(stale_slugs[:5])
        extra = f" (+{len(stale_slugs) - 5} more)" if len(stale_slugs) > 5 else ""
        warnings.append(
            f"{len(stale_slugs)} tracked broker entry/entries have last_verified older than "
            f"{STALENESS_MAX_DAYS} days ({preview}{extra}). Verify opt-out URLs and To: addresses."
        )

    if meta["subject_type"] == "minor" and meta.get("band_review_month"):
        if meta["band_review_month"] <= today.strftime("%Y-%m"):
            warnings.append(
                f"Minor age-band review month reached ({meta['band_review_month']}). "
                f"Run 'update --vault {meta['handle']} --minor-age-band <band>' or '--graduate-to-adult'."
            )
    if meta.get("archived_at"):
        warnings.append(
            f"Vault is archived ({meta['archived_at']}) and read-only. "
            "Initialize a fresh adult vault with 'init' for ongoing adult requests."
        )
    return warnings


# ---------------------------------------------------------------------------
# Path Jail, Permissions, Backup Exclusion & Atomic 0600 Writes
# ---------------------------------------------------------------------------

def is_symlink_path(path: Path) -> bool:
    raw = str(path)
    stripped = raw.rstrip("/\\")
    if not stripped:
        return False
    return os.path.islink(stripped) or os.path.islink(os.path.normpath(raw))


def is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _has_cloud_sync_marker(path: Path) -> Optional[str]:
    parts_lower = [part.lower() for part in path.parts]
    for idx in range(len(parts_lower) - 1):
        if parts_lower[idx] == "library" and parts_lower[idx + 1] == "cloudstorage":
            return "macOS Library/CloudStorage"
    for part in parts_lower:
        if part == "mobile documents":
            return "iCloud Mobile Documents"
        if part == "dropbox":
            return "Dropbox directory"
        if part.startswith("onedrive"):
            return "OneDrive directory"
    return None


def validate_path_jail(path: Path, label: str = "path", check_parent_symlink: bool = False) -> Path:
    """Refuse symlinks on target paths, repository/.git locations, and cloud-sync folders."""
    if is_symlink_path(path):
        raise KitError(f"Refusing symlink for {label}.")
    if check_parent_symlink:
        parent = path.parent
        if os.path.normpath(str(parent)) not in SYSTEM_SYMLINK_ROOTS and is_symlink_path(parent):
            raise KitError(f"Refusing symlink parent directory for {label}.")

    raw_cloud = _has_cloud_sync_marker(path)
    if raw_cloud:
        raise KitError(f"Refusing cloud-synced location for {label} ({raw_cloud}).")
    if any(part.lower() == ".git" for part in path.parts):
        raise KitError(f"Refusing .git path for {label}.")

    resolved = path.resolve(strict=False)
    if resolved == REPO_ROOT or is_subpath(resolved, REPO_ROOT):
        raise KitError(f"Refusing path inside the repository directory for {label}.")
    if any(part.lower() == ".git" for part in resolved.parts):
        raise KitError(f"Refusing .git path for {label}.")
    resolved_cloud = _has_cloud_sync_marker(resolved)
    if resolved_cloud:
        raise KitError(f"Refusing cloud-synced location for {label} ({resolved_cloud}).")

    for env_var in ONEDRIVE_ENV_VARS:
        od_raw = os.environ.get(env_var)
        if od_raw and od_raw.strip():
            od_resolved = Path(od_raw.strip()).resolve(strict=False)
            if resolved == od_resolved or is_subpath(resolved, od_resolved):
                raise KitError(f"Refusing cloud-synced location inside %{env_var}% for {label}.")

    for anc in [resolved] + list(resolved.parents):
        if os.path.lexists(str(anc / ".git")):
            raise KitError(f"Refusing path inside a Git repository (.git found) for {label}.")
        if os.path.lexists(str(anc / ".dropbox")):
            raise KitError(f"Refusing Dropbox-synced directory (.dropbox found) for {label}.")
        if os.path.lexists(str(anc / ".stfolder")):
            raise KitError(f"Refusing Syncthing-synced directory (.stfolder found) for {label}.")
    return resolved


def resolve_vault_paths(handle: str) -> Tuple[Path, Path, Path]:
    validate_handle(handle)
    raw_home = os.environ.get(HOME_ENV_VAR)
    if raw_home is not None:
        if not raw_home.strip():
            raise KitError(f"{HOME_ENV_VAR} is set but empty.")
        if not os.path.isabs(raw_home):
            raise KitError(f"{HOME_ENV_VAR} must be an absolute path.")
        home_dir = Path(raw_home.rstrip("/\\") or raw_home)
        validate_path_jail(home_dir, label=HOME_ENV_VAR)
    else:
        if os.name == "nt":
            base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
            home_dir = base / APP_NAME
        else:
            home_dir = Path.home() / ".local" / "share" / APP_NAME
        validate_path_jail(home_dir, label="default vault home")

    vaults_root = home_dir / "vaults"
    validate_path_jail(vaults_root, label="vaults root")
    vault_dir = vaults_root / handle
    validate_path_jail(vault_dir, label="vault directory")
    if not is_subpath(vault_dir.resolve(strict=False), vaults_root.resolve(strict=False)):
        raise KitError("Vault directory escaped vaults root.")
    return home_dir, vaults_root, vault_dir


def ensure_secure_dir(path: Path) -> None:
    apply_secure_umask()
    if is_symlink_path(path):
        raise KitError(f"Refusing symlink directory: {path.name}")
    path.mkdir(parents=True, exist_ok=True)
    if is_symlink_path(path):
        raise KitError(f"Refusing symlink directory: {path.name}")
    if os.name != "nt":
        os.chmod(path, 0o700)


def harden_vault_permissions(vault_dir: Path) -> None:
    if os.name == "nt":
        return
    if is_symlink_path(vault_dir):
        raise KitError("Refusing symlink vault directory.")
    if vault_dir.exists():
        os.chmod(vault_dir, 0o700)
    for name in (
        "subject.json", "tracker.db", "tracker.db-wal", "tracker.db-shm",
        "checklist.html", "packet.txt", "reminder.ics", "action-schedule.ics",
    ):
        fp = vault_dir / name
        if os.path.lexists(str(fp)):
            if is_symlink_path(fp):
                raise KitError(f"Refusing symlink inside vault: {name}")
            os.chmod(fp, 0o600)


def exclude_from_macos_backup(vault_dir: Path) -> None:
    """Best-effort macOS Time Machine exclusion xattr (never creates CACHEDIR.TAG)."""
    if sys.platform != "darwin":
        return
    try:
        libc = ctypes.CDLL("libc.dylib")
        libc.setxattr.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
            ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int,
        ]
        libc.setxattr.restype = ctypes.c_int
        payload = plistlib.dumps("com.apple.backupd", fmt=plistlib.FMT_BINARY)
        attr = b"com.apple.metadata:com_apple_backup_excludeItem"
        libc.setxattr(os.fsencode(str(vault_dir)), attr, payload, len(payload), 0, 0)
    except Exception:
        return


def atomic_write_text(target: Path, content: str, label: str = "output file") -> None:
    apply_secure_umask()
    validate_path_jail(target, label=label, check_parent_symlink=True)
    if target.exists() and target.is_dir():
        raise KitError(f"Target path is a directory, not a file: {label}")

    parent = target.parent
    if not parent.exists():
        validate_path_jail(parent, label=f"{label} parent")
        parent.mkdir(parents=True, exist_ok=True)
    if is_symlink_path(parent) and os.path.normpath(str(parent)) not in SYSTEM_SYMLINK_ROOTS:
        raise KitError(f"Refusing symlink parent directory for {label}.")

    data = content.encode("utf-8")
    tmp_path = parent / f".tmp-{uuid.uuid4().hex}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd: Optional[int] = None
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = None
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        if is_symlink_path(target):
            raise KitError(f"Refusing symlink for {label}.")
        os.replace(str(tmp_path), str(target))
        if os.name != "nt":
            os.chmod(target, 0o600)
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.lexists(str(tmp_path)):
            try:
                os.unlink(str(tmp_path))
            except OSError:
                pass
        raise


# ---------------------------------------------------------------------------
# Write-Time DLP, Schema Validation, Email & Strict URL Validators
# ---------------------------------------------------------------------------

def validate_dlp_text(text: str, field_name: str = "input") -> None:
    if not isinstance(text, str):
        raise KitError(f"{field_name} must be a string.")
    if "\x00" in text:
        raise KitError(f"NUL byte rejected in {field_name}.")
    for rule_name, pattern in DLP_PATTERNS:
        if pattern.search(text):
            raise KitError(f"DLP policy rejected {field_name}: sensitive pattern detected ({rule_name}).")


def validate_single_email(raw_email: str, field_name: str = "email") -> str:
    if not isinstance(raw_email, str):
        raise KitError(f"{field_name} must be a string.")
    val = raw_email.strip()
    if not val or len(val) > 254:
        raise KitError(f"Invalid {field_name}: must be a single non-empty email address.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in val):
        raise KitError(f"Invalid {field_name}: whitespace or control characters are not allowed.")
    if any(ch in val for ch in (",", ";", "<", ">", '"', "'", "\\", "?", "#", "&")):
        raise KitError(f"Invalid {field_name}: only a single plain email address is allowed.")
    parts = val.split("@")
    if len(parts) != 2 or not EMAIL_LOCAL_RE.match(parts[0]):
        raise KitError(f"Invalid {field_name}: invalid email local part or '@' syntax.")
    local, domain = parts[0], parts[1]
    try:
        domain.encode("ascii")
    except UnicodeEncodeError as exc:
        raise KitError(f"Invalid {field_name}: non-ASCII domain is not allowed.") from exc
    dom = domain.lower()
    if "." not in dom or dom.startswith(".") or dom.endswith(".") or ".." in dom:
        raise KitError(f"Invalid {field_name}: invalid domain syntax.")
    labels = dom.split(".")
    if not TLD_RE.match(labels[-1]) or any(not DNS_LABEL_RE.match(lbl) for lbl in labels):
        raise KitError(f"Invalid {field_name}: invalid domain label or TLD.")
    validate_dlp_text(val, field_name=field_name)
    return f"{local}@{dom}"


def validate_subject_data(data: Any, subject_type: str) -> Dict[str, str]:
    if not isinstance(data, dict):
        raise KitError("subject.json must be a JSON object.")
    for raw_key in data.keys():
        if not isinstance(raw_key, str):
            raise KitError("subject.json keys must be strings.")
        if raw_key.strip().lower() in FORBIDDEN_SUBJECT_KEYS:
            raise KitError(f"Forbidden sensitive key rejected in subject.json: {raw_key!r}.")

    expected = MINOR_SUBJECT_KEYS if subject_type == "minor" else ADULT_SUBJECT_KEYS
    actual = set(data.keys())
    if actual != expected:
        raise KitError(
            f"Invalid subject.json schema for {subject_type}: "
            f"missing={sorted(expected - actual)}, unexpected={sorted(actual - expected)}."
        )

    cleaned: Dict[str, str] = {}
    for key in sorted(expected):
        val = data[key]
        if not isinstance(val, str):
            raise KitError(f"subject.json field {key!r} must be a string.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
            raise KitError(f"subject.json field {key!r} must not contain CR/LF or control characters.")
        stripped = val.strip()
        if not stripped or len(stripped) > 200:
            raise KitError(f"subject.json field {key!r} must be 1-200 non-empty characters.")
        validate_dlp_text(stripped, field_name=f"subject.{key}")
        if key in ("contact_alias", "guardian_contact_email"):
            stripped = validate_single_email(stripped, field_name=f"subject.{key}")
        cleaned[key] = stripped
    return cleaned


def domain_matches_allowlist(host: str, allowed_domains: Iterable[str]) -> bool:
    host_l = host.lower()
    for raw in allowed_domains:
        dom = raw.strip().lower()
        if dom and (host_l == dom or host_l.endswith("." + dom)):
            return True
    return False


def validate_profile_url(raw_url: str, broker: Dict[str, Any]) -> Tuple[str, str]:
    if not isinstance(raw_url, str) or not raw_url or len(raw_url) > MAX_URL_LENGTH:
        raise KitError(f"Profile URL must be 1-{MAX_URL_LENGTH} characters.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_url) or "\\" in raw_url:
        raise KitError("Profile URL must not contain whitespace, control characters, or backslashes.")
    validate_dlp_text(raw_url, field_name="profile URL")

    parsed = urlparse.urlsplit(raw_url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise KitError("Profile URL must use the https:// scheme with a valid host.")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise KitError("Profile URL must not contain userinfo (@).")

    try:
        port = parsed.port
    except ValueError as exc:
        raise KitError("Profile URL contains an invalid port.") from exc
    if port not in (None, 443):
        raise KitError("Profile URL must use default HTTPS port (443).")

    hostname = parsed.hostname
    if not hostname or hostname.endswith("."):
        raise KitError("Profile URL has an invalid hostname.")
    host_lower = hostname.lower()
    try:
        ipaddress.ip_address(host_lower.strip("[]"))
    except ValueError:
        pass
    else:
        raise KitError("Profile URL must not use an IP address literal.")
    if ":" in parsed.netloc and port != 443:
        raise KitError("Profile URL contains an invalid host/port syntax.")

    try:
        parsed.netloc.split(":", 1)[0].encode("ascii")
        hostname.encode("ascii")
    except UnicodeEncodeError as exc:
        raise KitError("Profile URL hostname must be ASCII-only.") from exc

    allowed = [str(broker["canonical_domain"]).lower()] if broker.get("canonical_domain") else []
    allowed.extend(str(d).lower() for d in broker.get("allowed_email_domains", []))
    if any(lbl.startswith("xn--") for lbl in host_lower.split(".")) and host_lower not in allowed:
        raise KitError("Punycode hostname does not match allowed broker domains.")
    if not domain_matches_allowlist(host_lower, allowed):
        raise KitError(f"Profile URL host {host_lower!r} does not match broker {broker['slug']!r}.")

    raw_path = parsed.path or ""
    if any(tok in raw_path.lower() for tok in ("%2e", "%2f", "%5c", "%00")):
        raise KitError("Profile URL path contains forbidden percent-encoded traversal characters.")
    if any(seg in (".", "..") for seg in raw_path.split("/")):
        raise KitError("Profile URL path must not contain dot-segments ('.' or '..').")

    unquoted = raw_path
    for _ in range(3):
        unquoted = urlparse.unquote(unquoted)
        if any(tok in unquoted.lower() for tok in ("%2e", "%2f", "%5c", "%00")) or "\\" in unquoted or "\x00" in unquoted:
            raise KitError("Profile URL decoded path contains forbidden traversal characters.")
        if any(seg in (".", "..") for seg in unquoted.split("/")):
            raise KitError("Profile URL decoded path contains dot-segment traversal.")

    normalized = urlparse.urlunsplit(("https", host_lower, raw_path, parsed.query, parsed.fragment))
    return host_lower, normalized


def validate_https_href(url: str) -> str:
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise KitError("Invalid HTTPS link URL.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise KitError("HTTPS link URL contains whitespace or control characters.")
    parsed = urlparse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.netloc or "@" in parsed.netloc:
        raise KitError(f"Non-HTTPS or unsafe href rejected: {url!r}")
    return url


def build_mailto_url(broker: Dict[str, Any], subject_text: str, subject_type: str) -> Optional[str]:
    """Build strict mailto:<to>?subject=<ascii> link for self vaults only (zero body/bcc/cc/authuser)."""
    if subject_type != "self" or not broker.get("privacy_email"):
        return None
    email = validate_single_email(str(broker["privacy_email"]), field_name="broker privacy_email")
    email_domain = email.split("@", 1)[1].lower()
    allowed_email = [str(d).lower() for d in broker.get("allowed_email_domains", [])]
    if not allowed_email or not domain_matches_allowlist(email_domain, allowed_email):
        raise KitError(f"Broker {broker['slug']!r} privacy_email domain is not in allowed_email_domains.")

    if not subject_text or len(subject_text) > MAX_MAILTO_SUBJECT_LENGTH:
        raise KitError("mailto subject must be 1-120 ASCII characters.")
    try:
        subject_text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise KitError("mailto subject must be strictly ASCII.") from exc
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in subject_text):
        raise KitError("mailto subject must not contain CR/LF or control characters.")
    if any(bad in subject_text.lower() for bad in MAILTO_FORBIDDEN_SUBSTRINGS):
        raise KitError("mailto subject contains forbidden header parameter injection.")
    return f"mailto:{email}?subject={urlparse.quote(subject_text, safe='')}"


# ---------------------------------------------------------------------------
# SQLite Storage, Seeding & Exact State Machine
# ---------------------------------------------------------------------------

def open_db(vault_dir: Path, must_exist: bool = True) -> sqlite3.Connection:
    apply_secure_umask()
    db_path = vault_dir / "tracker.db"
    validate_path_jail(db_path, label="tracker.db")
    if must_exist and not db_path.is_file():
        raise KitError(f"Vault '{vault_dir.name}' does not exist. Run 'init --vault {vault_dir.name}' first.")
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=10000;")
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def ensure_alerts_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS alerts ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, source TEXT NOT NULL, "
        "summary TEXT NOT NULL, broker_slug TEXT, action_url TEXT, observed_at TEXT NOT NULL, "
        "status TEXT NOT NULL, resolved_at TEXT, updated_at TEXT NOT NULL)"
    )


def load_alerts(conn: sqlite3.Connection, open_only: bool = False) -> List[Dict[str, Any]]:
    has_tbl = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='alerts' LIMIT 1"
    ).fetchone()
    if has_tbl is None:
        return []
    sql = "SELECT * FROM alerts" + (" WHERE status = 'open'" if open_only else "") + " ORDER BY id DESC"
    return [dict(r) for r in conn.execute(sql).fetchall()]


def load_vault_meta(conn: sqlite3.Connection) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM vault_meta LIMIT 1").fetchone()
    if row is None:
        raise KitError("Vault metadata is missing or corrupted.")
    return dict(row)


def require_writable_vault(meta: Dict[str, Any]) -> None:
    if meta.get("archived_at") is not None:
        raise KitError(
            f"Vault '{meta['handle']}' is archived ({meta['archived_at']}) and read-only. "
            "Only 'status' and 'export' are permitted on archived vaults."
        )


def load_subject_json(vault_dir: Path, subject_type: str) -> Dict[str, str]:
    subject_path = vault_dir / "subject.json"
    validate_path_jail(subject_path, label="subject.json")
    if not subject_path.is_file():
        raise KitError("Missing subject.json in vault.")
    try:
        raw = json.loads(subject_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise KitError("subject.json contains invalid JSON.") from exc
    return validate_subject_data(raw, subject_type)


def log_event(
    conn: sqlite3.Connection,
    event_type: str,
    summary: str,
    item_id: Optional[int] = None,
    timestamp: Optional[str] = None,
) -> None:
    """Persist strictly non-PII event audit record."""
    conn.execute(
        "INSERT INTO events (timestamp, event_type, item_id, summary) VALUES (?, ?, ?, ?)",
        (timestamp or get_now_utc_iso(), event_type, item_id, summary),
    )


def insert_item(conn: sqlite3.Connection, broker: Dict[str, Any], now_iso: str, ignore: bool = True) -> Optional[int]:
    verb = "INSERT OR IGNORE" if ignore else "INSERT"
    cur = conn.execute(
        f"{verb} INTO items (broker_slug, umbrella_group, channel, status, updated_at) "
        "VALUES (?, ?, ?, 'todo', ?)",
        (broker["slug"], broker.get("umbrella_group"), broker["channel"], now_iso),
    )
    return int(cur.lastrowid) if cur.rowcount > 0 else None


def seed_initial_items(
    conn: sqlite3.Connection,
    brokers: Sequence[Dict[str, Any]],
    subject_type: str,
    state_code: str,
    minor_age_band: Optional[str],
    now_iso: str,
) -> int:
    seeded = 0
    for broker in brokers:
        ch = broker["channel"]
        if subject_type == "minor":
            should_seed = bool(minor_age_band and minor_age_band in (broker.get("minor_federal_bands") or []))
        else:
            should_seed = (
                (ch == "federal" and not broker.get("minor_only", False))
                or (ch == "state_portal" and state_code == "CA")
                or (ch in BROKER_CHANNELS)
            )
        if should_seed and insert_item(conn, broker, now_iso, ignore=True) is not None:
            seeded += 1
    return seeded


def enrich_items(
    conn: sqlite3.Connection,
    brokers_by_slug: Dict[str, Dict[str, Any]],
    today: datetime.date,
) -> List[Dict[str, Any]]:
    rows = conn.execute("SELECT * FROM items ORDER BY id ASC").fetchall()
    profiles_by_item: Dict[int, List[Dict[str, Any]]] = {}
    for prow in conn.execute("SELECT id, item_id, domain, profile_url, status, last_seen_at FROM item_profiles ORDER BY id ASC"):
        profiles_by_item.setdefault(prow["item_id"], []).append(dict(prow))

    enriched: List[Dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        broker = brokers_by_slug.get(item["broker_slug"], {})
        profs = profiles_by_item.get(item["id"], [])
        active = [p for p in profs if p["status"] == "active"]
        due_d = parse_iso_date(item.get("due_at"))
        next_d = parse_iso_date(item.get("next_check_at"))

        item["broker_name"] = broker.get("name", item["broker_slug"])
        item["canonical_domain"] = broker.get("canonical_domain", "")
        item["opt_out_url"] = broker.get("opt_out_url", "")
        item["privacy_email"] = broker.get("privacy_email")
        item["drop_deferrable"] = bool(broker.get("drop_deferrable", False))
        item["requires_email_click"] = bool(broker.get("requires_email_click", False))
        item["is_overdue"] = item["status"] == "sent" and due_d is not None and due_d < today
        item["is_voluntary_followup"] = (
            item["status"] == "sent" and due_d is None and next_d is not None and next_d <= today
        )
        item["profiles"] = profs
        item["active_profiles"] = active
        item["removed_profiles"] = [p for p in profs if p["status"] == "absent"]
        item["active_profile_count"] = len(active)
        item["removed_profile_count"] = len(item["removed_profiles"])
        item["is_due"] = is_item_due(item, today)
        enriched.append(item)
    return enriched


def is_item_due(item: Dict[str, Any], today: datetime.date) -> bool:
    if item["status"] == "done":
        return False
    next_check = parse_iso_date(item.get("next_check_at"))
    if next_check is not None and next_check > today:
        return False
    if item["status"] == "sent" and not item["is_overdue"] and item.get("next_check_at") is None:
        return False
    return True


def priority_sort_key(item: Dict[str, Any]) -> Tuple[int, int, str, int]:
    status, item_id = item["status"], int(item["id"])
    if status == "relisted":
        return (0, 0, "", item_id)
    if item["is_overdue"]:
        return (1, 0, item.get("due_at") or "", item_id)
    if item["is_voluntary_followup"]:
        return (2, 0 if item["channel"] == "state_portal" else 1, item.get("next_check_at") or "", item_id)
    if status == "needs_human":
        return (3, 0 if item.get("blocker_code") == "email_click" else 1, "", item_id)
    if status == "todo":
        return (4, CHANNEL_SORT_ORDER.get(item["channel"], 9), "", item_id)
    if status in ("broker_confirmed", "verified_absent", "not_found"):
        return (5, 0, item.get("next_check_at") or "", item_id)
    if status == "sent":
        return (6, 0, item.get("due_at") or item.get("next_check_at") or "", item_id)
    return (7, 0, "", item_id)


def compute_drop_window_days(jurisdictions: Dict[str, Dict[str, Any]], today: datetime.date) -> int:
    ca_jur = jurisdictions.get("CA")
    if not ca_jur:
        raise KitError("CA entry missing from jurisdictions.json.")
    key = "drop_window_days_2026" if today < datetime.date(2027, 1, 1) else "drop_window_days_2027"
    val = ca_jur.get(key)
    if not isinstance(val, int) or val <= 0:
        raise KitError(f"Invalid CA DROP window ({key}) in jurisdictions.json.")
    return val


def apply_status_transition(
    conn: sqlite3.Connection,
    meta: Dict[str, Any],
    item: Dict[str, Any],
    new_status: str,
    blocker: Optional[str],
    brokers_by_slug: Dict[str, Dict[str, Any]],
    jurisdictions: Dict[str, Dict[str, Any]],
    today: datetime.date,
    now_iso: str,
) -> str:
    if new_status not in VALID_STATUSES:
        raise KitError(f"Unsupported status: {new_status!r}")
    if new_status == "needs_human":
        if not blocker or blocker not in VALID_BLOCKERS:
            raise KitError(f"Status 'needs_human' requires --blocker in {', '.join(VALID_BLOCKERS)}.")
    elif blocker is not None:
        raise KitError("--blocker may only be set when --status is 'needs_human'.")

    ch, old_status = item["channel"], item["status"]
    submitted_at, due_at = item["submitted_at"], item["due_at"]
    last_checked_at, next_check_at = item["last_checked_at"], item["next_check_at"]
    blocker_code = item["blocker_code"]
    today_str = today.isoformat()
    cadence_next = (today + datetime.timedelta(days=int(meta["cadence_days"]))).isoformat()
    jur = resolve_jurisdiction(jurisdictions, meta["state_code"])

    if new_status == "todo":
        blocker_code, due_at, next_check_at = None, None, None
    elif new_status == "done":
        if ch == "state_portal":
            old_next = parse_iso_date(item.get("next_check_at"))
            if old_status != "sent" or old_next is None or old_next > today:
                raise KitError(
                    "Status 'done' on CA DROP is only allowed after status='sent' once next_check_at has passed."
                )
        elif ch != "federal":
            raise KitError(
                f"Status 'done' is rejected on channel '{ch}'. Use 'broker_confirmed' or 'verified_absent'."
            )
        blocker_code, due_at, next_check_at, last_checked_at = None, None, None, today_str
    elif new_status == "not_found":
        last_checked_at, next_check_at, blocker_code, due_at = today_str, cadence_next, None, None
    elif new_status == "sent":
        submitted_at, blocker_code = today_str, None
        if ch == "state_portal":
            window_end = (today + datetime.timedelta(days=compute_drop_window_days(jurisdictions, today))).isoformat()
            due_at, next_check_at = None, window_end
            deferred = 0
            for trow in conn.execute("SELECT id, broker_slug FROM items WHERE status = 'todo'").fetchall():
                if brokers_by_slug.get(trow["broker_slug"], {}).get("drop_deferrable"):
                    conn.execute("UPDATE items SET next_check_at = ?, updated_at = ? WHERE id = ?", (window_end, now_iso, trow["id"]))
                    deferred += 1
            if deferred:
                log_event(conn, "drop_deferral", f"Deferred {deferred} drop_deferrable todo items until {window_end}", item["id"], now_iso)
        elif ch in BROKER_CHANNELS and jur.get("sla_days") is not None:
            due_at = (today + datetime.timedelta(days=int(jur["sla_days"]))).isoformat()
            next_check_at = None
        else:
            due_at = None
            next_check_at = (today + datetime.timedelta(days=VOLUNTARY_FOLLOWUP_DAYS)).isoformat()
    elif new_status == "broker_confirmed":
        blocker_code, due_at, next_check_at = None, None, cadence_next
    elif new_status == "verified_absent":
        conn.execute("UPDATE item_profiles SET status = 'absent' WHERE item_id = ?", (item["id"],))
        blocker_code, due_at, last_checked_at, next_check_at = None, None, today_str, cadence_next
    elif new_status == "needs_human":
        blocker_code, next_check_at = blocker, None
    elif new_status == "relisted":
        submitted_at, due_at, next_check_at, blocker_code = None, None, None, None

    conn.execute(
        "UPDATE items SET status=?, blocker_code=?, submitted_at=?, due_at=?, "
        "last_checked_at=?, next_check_at=?, updated_at=? WHERE id=?",
        (new_status, blocker_code, submitted_at, due_at, last_checked_at, next_check_at, now_iso, item["id"]),
    )
    detail = f"status {old_status}->{new_status}" + (f" blocker={blocker_code}" if blocker_code else "")
    log_event(conn, "status_change", detail, item["id"], now_iso)
    return new_status


# ---------------------------------------------------------------------------
# Notice Builders, HTML/TXT Renderers, RFC 5545 .ics & CSV Escaping
# ---------------------------------------------------------------------------

def build_mailto_subject(jur: Dict[str, Any], state_code: str, item: Dict[str, Any], is_umbrella: bool) -> str:
    if item["status"] == "relisted":
        base = "Relisted Profile Removal Follow-Up"
    elif item["is_overdue"]:
        base = "Overdue Privacy Request Follow-Up"
    elif item["is_voluntary_followup"]:
        base = "Voluntary Privacy Suppression Follow-Up"
    elif jur["tier"] == "ca_portal_and_broad":
        base = "California CCPA Deletion and Opt-Out Request"
    elif jur["tier"] == "opt_out_of_sale_only":
        base = f"{state_code} Opt-Out of Sale Request"
    else:
        base = "Voluntary Privacy Suppression Request"
    return base + (" (All Affiliated Brands)" if is_umbrella else "")


def build_notice_text(
    meta: Dict[str, Any],
    subject: Dict[str, str],
    jur: Dict[str, Any],
    group_items: Sequence[Dict[str, Any]],
    today: datetime.date,
    mode: str = "standard",
) -> str:
    lead = group_items[0]
    state_code, tier = meta["state_code"], jur["tier"]
    is_minor, is_umbrella = meta["subject_type"] == "minor", len(group_items) > 1
    brands = ", ".join(it["broker_name"] for it in group_items)
    scope_phrase = f"across {brands}" if is_umbrella else f"for {brands}"
    profile_urls = [p["profile_url"] for it in group_items for p in it.get("active_profiles", [])]
    lines = [f"Date: {today.isoformat()}", "Attn: Privacy & Data Protection Team", ""]

    if is_minor:
        lines.append(
            f"I am the parent or legal guardian of {GUARDIAN_PLACEHOLDER}, a minor residing in {subject['city']}, {state_code}."
        )
        if tier == "ca_portal_and_broad":
            lines.append(
                f"Pursuant to the {CA_DIRECT_LAW_NAME} ({CA_DIRECT_CITATION}), I request permanent deletion and "
                f"opt-out of sale/sharing for the minor named above {scope_phrase}."
            )
            lines.append(
                "Publicly Available Information (PAI) Caveat: To the extent any record is asserted to be publicly "
                "available information, I also request immediate voluntary suppression under your privacy policy."
            )
        elif tier == "opt_out_of_sale_only":
            lines.append(
                f"Pursuant to {jur['law_name']} ({jur['statute_citation']}), I exercise the right to opt out of "
                f"the sale of personal data for the minor named above {scope_phrase} and request voluntary suppression."
            )
        else:
            lines.append(
                f"Under your published privacy policy, I request voluntary suppression and removal of any listing "
                f"associated with the minor named above {scope_phrase}."
            )
        lines.extend([
            "",
            "Minor Subject: the minor named above",
            f"Guardian Name: {subject['guardian_name']}",
            f"City / State: {subject['city']}, {state_code}",
            f"Guardian Reply Email: {subject['guardian_contact_email']}",
        ])
    else:
        if mode == "overdue":
            lines.append(
                f"This is an overdue follow-up to my request submitted on {lead.get('submitted_at') or 'an earlier date'} "
                f"(statutory deadline: {lead.get('due_at') or 'elapsed'}) {scope_phrase}."
            )
        elif mode == "relisted":
            lines.append(
                f"My personal listing reappeared after a prior removal {scope_phrase}. "
                "Please re-suppress my record permanently and prevent re-ingestion."
            )
        elif mode == "voluntary_followup":
            lines.append(
                f"This is a courtesy follow-up to my voluntary suppression request submitted on "
                f"{lead.get('submitted_at') or 'more than 30 days ago'} {scope_phrase}."
            )

        if tier == "ca_portal_and_broad":
            lines.append(
                f"As a resident of {subject['city']}, California, I request deletion of my personal information "
                f"and opt-out of sale/sharing under the {CA_DIRECT_LAW_NAME} ({CA_DIRECT_CITATION}) {scope_phrase}."
            )
            lines.append(
                "Publicly Available Information (PAI) Caveat: To the extent any portion of my listing is asserted "
                "to be publicly available information, I also request voluntary suppression under your privacy policy."
            )
        elif tier == "opt_out_of_sale_only":
            lines.append(
                f"As a resident of {subject['city']}, {state_code}, I exercise my statutory right to opt out of "
                f"the sale of my personal information under {jur['law_name']} ({jur['statute_citation']}) {scope_phrase}, "
                "and request voluntary suppression of any public listing."
            )
        else:
            lines.append(
                f"As a resident of {subject['city']}, {state_code}, I request voluntary suppression and removal "
                f"of my public profile listing under your published privacy policy {scope_phrase}."
            )
        if is_umbrella:
            domains = ", ".join(it["canonical_domain"] for it in group_items if it.get("canonical_domain"))
            lines.append(f"Please apply this request across all affiliated brands: {domains}.")
        if mode == "overdue" and jur.get("sla_days") is not None:
            lines.append(
                f"If not resolved promptly, I intend to file a complaint with the state regulator ({jur['ag_complaint_url']})."
            )
        lines.extend([
            "",
            f"Full Name: {subject['full_name']}",
            f"City / State: {subject['city']}, {state_code}",
            f"Reply Email: {subject['contact_alias']}",
        ])

    if profile_urls:
        lines.extend(["", "Specific Profile URL(s):"] + [f"- {u}" for u in profile_urls])
    lines.extend(["", "Please confirm completion in writing to the reply email listed above."])
    return "\n".join(lines)


def build_manual_search_url(canonical_domain: str, full_name: str, city: str) -> str:
    query = f'site:{canonical_domain} "{full_name}" "{city}"'
    return validate_https_href("https://duckduckgo.com/?q=" + urlparse.quote_plus(query))


def group_commercial_items(items: Sequence[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
    by_umbrella: Dict[str, List[Dict[str, Any]]] = {}
    for it in items:
        if it.get("umbrella_group"):
            by_umbrella.setdefault(it["umbrella_group"], []).append(it)
    seen: set = set()
    groups: List[List[Dict[str, Any]]] = []
    for it in items:
        ug = it.get("umbrella_group")
        if ug and len(by_umbrella.get(ug, [])) > 1:
            if ug not in seen:
                seen.add(ug)
                groups.append(
                    sorted(by_umbrella[ug], key=lambda x: (0 if x["channel"] != "umbrella_child" else 1, int(x["id"])))
                )
        else:
            groups.append([it])
    return groups


def format_record_command(handle: str, group_items: Sequence[Dict[str, Any]], status: str) -> str:
    safe_h = shlex.quote(handle)
    if len(group_items) > 1:
        ids_csv = ",".join(str(it["id"]) for it in group_items)
        return f"python3 {CLI_NAME} record --vault {safe_h} --ids {ids_csv} --status {status}"
    return f"python3 {CLI_NAME} record --vault {safe_h} --item {group_items[0]['id']} --status {status}"


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def format_umbrella_name(umbrella_group: Optional[str]) -> str:
    raw = str(umbrella_group or "").strip()
    return UMBRELLA_DISPLAY_NAMES.get(raw.lower(), raw.title())


def _notice_mode(item: Dict[str, Any]) -> str:
    if item["status"] == "relisted":
        return "relisted"
    if item["is_overdue"]:
        return "overdue"
    if item["is_voluntary_followup"]:
        return "voluntary_followup"
    return "standard"


def _render_html_card(
    meta: Dict[str, Any],
    subject: Dict[str, str],
    jur: Dict[str, Any],
    jurisdictions: Dict[str, Dict[str, Any]],
    brokers_by_slug: Dict[str, Dict[str, Any]],
    group_items: Sequence[Dict[str, Any]],
    today: datetime.date,
    card_kind: str,
) -> str:
    lead = group_items[0]
    lead_broker = brokers_by_slug.get(lead["broker_slug"], {})
    handle, subject_type = meta["handle"], meta["subject_type"]
    is_minor, is_umbrella = subject_type == "minor", len(group_items) > 1
    has_active = any(it["active_profile_count"] > 0 for it in group_items)

    classes = ["card"]
    if card_kind in ("escalation", "followup", "blocker"):
        classes.append(f"card-{card_kind}")
    elif is_umbrella:
        classes.extend(["card-umbrella", "card-confirmed" if has_active else "card-proactive"])
    elif card_kind in ("confirmed", "proactive"):
        classes.append(f"card-{card_kind}")

    badges: List[str] = []
    if lead["status"] == "relisted":
        badges.append('<span class="badge badge-relisted">Relisted</span>')
    elif lead["is_overdue"]:
        badges.append('<span class="badge badge-overdue">Overdue</span>')
    elif lead["is_voluntary_followup"]:
        lbl = "DROP Check" if lead["channel"] == "state_portal" else "Day-30+ Check"
        badges.append(f'<span class="badge badge-followup">{_esc(lbl)}</span>')
    elif lead["status"] == "needs_human":
        bcode = lead.get("blocker_code") or "manual"
        blocker_labels = {
            "email_click": "Email Click",
            "captcha": "CAPTCHA",
            "sms": "SMS Check",
            "id_gate": "ID Gate",
            "phone_call": "Phone Call",
            "manual_portal": "Manual Portal",
            "login_required": "Login Needed",
        }
        badges.append(f'<span class="badge badge-blocker">{_esc(blocker_labels.get(bcode, bcode))}</span>')
    elif lead["status"] == "done":
        badges.append('<span class="badge badge-done">Done</span>')
    elif lead["status"] in ("broker_confirmed", "verified_absent"):
        lbl = "Confirmed" if lead["status"] == "broker_confirmed" else "Verified Out"
        badges.append(f'<span class="badge badge-done">{lbl}</span>')
    elif lead["status"] == "sent":
        badges.append('<span class="badge badge-todo">In Flight</span>')
    elif has_active:
        badges.append('<span class="badge badge-followup">Live Profile</span>')
    elif lead["status"] == "todo" and not lead["is_due"]:
        badges.append('<span class="badge badge-todo">DROP Deferred</span>')
    else:
        badges.append(f'<span class="badge badge-todo">{_esc(lead["status"].replace("_", " ").title())}</span>')

    id_tags = ", ".join(f"#{it['id']}" for it in group_items)
    title = (
        f"{format_umbrella_name(lead['umbrella_group'])} Umbrella ({len(group_items)} sites)"
        if is_umbrella else f"{lead['broker_name']}"
    )
    all_active = [p for it in group_items for p in it.get("active_profiles", [])]
    broker_meta_bits: List[str] = [f"#{lead['id']}" if not is_umbrella else id_tags]
    if lead.get("canonical_domain"):
        broker_meta_bits.append(str(lead["canonical_domain"]))

    # Column 3: Concrete Exposure & Action Signal
    signal_bits: List[str] = []
    if all_active:
        n_prof = len(all_active)
        signal_bits.append(f"{n_prof} live profile{'s' if n_prof != 1 else ''}")
    if lead.get("notes"):
        signal_bits.append(str(lead["notes"]))
    elif lead["channel"] == "federal":
        signal_bits.append("Credit / bureau freeze")
    elif lead["channel"] == "state_portal":
        signal_bits.append("One-stop CA broker deletion")
    elif is_umbrella:
        signal_bits.append(f"Batch opt-out · {len(group_items)} brands")
    elif lead.get("drop_deferrable"):
        signal_bits.append("Back-end B2B broker")
    elif lead["channel"] == "email_broker":
        signal_bits.append("Direct privacy email")
    else:
        signal_bits.append("Web opt-out form")
    if any(it.get("requires_email_click") for it in group_items) and lead["status"] not in ("done", "verified_absent"):
        signal_bits.append("24h click")

    # Column 4: Window / SLA / Deadline
    window_text = ""
    window_cls = "col-window"
    due_d = parse_iso_date(lead.get("due_at"))
    next_d = parse_iso_date(lead.get("next_check_at"))
    if lead["is_overdue"] and due_d is not None:
        days_late = max(1, (today - due_d).days)
        window_text = f"{days_late}d overdue"
        window_cls = "col-window win-danger"
    elif lead["status"] == "relisted":
        window_text = "Re-exposed"
        window_cls = "col-window win-danger"
    elif lead["status"] == "needs_human" and lead.get("blocker_code") == "email_click":
        window_text = "Expires ~24h"
        window_cls = "col-window win-warn"
    elif lead["status"] == "needs_human":
        window_text = "Manual step"
        window_cls = "col-window win-warn"
    elif lead["is_voluntary_followup"]:
        window_text = "Check now"
        window_cls = "col-window win-warn"
    elif lead["status"] == "sent" and due_d is not None:
        window_text = f"Due {due_d.isoformat()}"
        window_cls = "col-window win-accent"
    elif lead["status"] in ("sent", "todo") and next_d is not None:
        window_text = f"Check {next_d.isoformat()}"
        window_cls = "col-window win-accent"
    elif lead["status"] in ("done", "broker_confirmed", "verified_absent"):
        window_text = f"Recheck {next_d.isoformat()}" if next_d else "Active"
        window_cls = "col-window win-ok"
    elif lead["channel"] == "state_portal":
        window_text = f"{compute_drop_window_days(jurisdictions, today)}d window"
    elif lead["channel"] == "federal":
        window_text = "Free baseline"
    elif jur.get("sla_days") is not None:
        window_text = f"{jur['sla_days']}d {meta['state_code']} SLA"
    else:
        window_text = "Voluntary"

    meta_bits = [f"Channel: {_esc(lead['channel'])}"]
    for lbl, key in (("Domain", "canonical_domain"), ("Submitted", "submitted_at"), ("Due", "due_at"),
                     ("Next Check", "next_check_at"), ("Ref", "confirmation_ref")):
        if lead.get(key):
            meta_bits.append(f"{lbl}: {_esc(lead[key])}")

    parts = [
        '<article class="exposure-item">',
        '<details class="exposure-row">',
        '  <summary>',
        f'    <div class="col-status">{"".join(badges)}</div>',
        '    <div class="col-broker">',
        f'      <div class="broker-name">{_esc(title)}</div>',
        f'      <div class="broker-meta">{_esc(" · ".join(broker_meta_bits))}</div>',
        '    </div>',
        f'    <div class="col-signal">{_esc(" · ".join(signal_bits))}</div>',
        f'    <div class="{window_cls}">{_esc(window_text)}</div>',
        '    <span class="col-cta">Open &#9662;</span>',
        '  </summary>',
        '  <div class="row-body">',
        f'    <div class="meta-row">{" ".join(f"<span>{b}</span>" for b in meta_bits)}</div>',
    ]
    if lead.get("notes"):
        parts.append(f'    <p class="muted"><strong>Notes:</strong> {_esc(lead["notes"])}</p>')

    if is_umbrella:
        parts.append('    <p class="muted"><strong>Included child items &amp; brands:</strong></p><ul class="profile-list">')
        for it in group_items:
            u = validate_https_href(it["opt_out_url"]) if it.get("opt_out_url") else ""
            link = f': <a href="{_esc(u)}" target="_blank" rel="noopener noreferrer">{_esc(u)}</a>' if u else ""
            parts.append(f'      <li><strong>#{it["id"]}</strong> {_esc(it["broker_name"])} ({_esc(it["canonical_domain"])}){link}</li>')
        parts.append("    </ul>")

    if all_active:
        parts.append('    <p class="muted"><strong>Confirmed live profile URL(s):</strong></p><ul class="profile-list">')
        for prof in all_active:
            href = validate_https_href(prof["profile_url"])
            parts.append(
                f'      <li><a href="{_esc(href)}" target="_blank" rel="noopener noreferrer">{_esc(href)}</a> '
                f'<span class="muted">(seen {_esc(prof["last_seen_at"])})</span></li>'
            )
        parts.append("    </ul>")

    actions: List[str] = []
    if lead.get("opt_out_url"):
        opt_href = validate_https_href(lead["opt_out_url"])
        btn_lbl = "Check DROP Portal Status" if (lead["channel"] == "state_portal" and lead["is_voluntary_followup"]) else "Open Opt-Out / Portal"
        actions.append(f'<a class="btn btn-primary" href="{_esc(opt_href)}" target="_blank" rel="noopener noreferrer">{_esc(btn_lbl)}</a>')

    is_broker_card = lead["channel"] in BROKER_CHANNELS
    email_subject = build_mailto_subject(jur, meta["state_code"], lead, is_umbrella) if is_broker_card else ""
    mailto_href: Optional[str] = None
    if is_broker_card:
        mailto_href = build_mailto_url(lead_broker, email_subject, subject_type)
        if not mailto_href and lead_broker.get("privacy_email"):
            parts.append(
                f'    <p class="muted"><strong>Copy-Only Recipient:</strong> {_esc(lead_broker["privacy_email"])} '
                "(email links are intentionally omitted on assisted-adult and minor checklists).</p>"
            )
        if not is_minor and lead.get("canonical_domain"):
            s_href = build_manual_search_url(lead["canonical_domain"], subject["full_name"], subject["city"])
            actions.append(
                f'<a class="btn btn-secondary" href="{_esc(s_href)}" target="_blank" rel="noopener noreferrer">'
                "Manual site: Search (sends name + city to DuckDuckGo)</a>"
            )

    if lead["channel"] != "state_portal":
        if (lead["is_overdue"] or lead["status"] == "relisted") and jur.get("sla_days") is not None:
            ag = validate_https_href(jur["ag_complaint_url"])
            ag_lbl = (
                "File CPPA Complaint (CA)"
                if meta["state_code"] == "CA"
                else f"File State Regulator / AG Complaint ({meta['state_code']})"
            )
            actions.append(
                f'<a class="btn btn-secondary" href="{_esc(ag)}" target="_blank" rel="noopener noreferrer">'
                f'{_esc(ag_lbl)}</a>'
            )
        elif lead["is_voluntary_followup"] or (lead["status"] == "relisted" and jur.get("sla_days") is None):
            actions.append(f'<a class="btn btn-secondary" href="{_esc(validate_https_href(NAAG_URL))}" target="_blank" rel="noopener noreferrer">Find Your State AG (NAAG)</a>')
            actions.append(f'<a class="btn btn-secondary" href="{_esc(validate_https_href(FTC_REPORT_URL))}" target="_blank" rel="noopener noreferrer">Report Fraud to FTC</a>')

    if actions:
        parts.append(f'    <div class="actions">{"".join(actions)}</div>')

    if lead["channel"] == "state_portal":
        w_days = compute_drop_window_days(jurisdictions, today)
        if lead["is_voluntary_followup"]:
            parts.append(
                '    <p><strong>Post-Window Check:</strong> The CA DROP processing window has elapsed. '
                "Sign in to the official CPPA DROP portal to verify status, then mark this item done "
                "(do not file an AG complaint against CPPA DROP).</p>"
            )
        elif lead["status"] == "todo":
            parts.append(
                f'    <p>Submit one deletion request in CA DROP. Recording <code>--status sent</code> defers '
                f"back-end data brokers for {w_days} days while keeping consumer people-search sites in your Day-1 sprint.</p>"
            )

    if is_broker_card and lead["status"] != "done":
        notice = build_notice_text(meta, subject, jur, group_items, today, mode=_notice_mode(lead))
        lbl = (
            "Guardian Deletion Notice (fill in minor's name manually; select text with Cmd/Ctrl+A and copy)" if is_minor else
            "Combined Umbrella Notice (select text with Cmd/Ctrl+A and copy)" if is_umbrella else
            "Removal / Opt-Out Notice (select text with Cmd/Ctrl+A and copy)"
        )
        email_meta_html = ""
        if lead_broker.get("privacy_email"):
            email_meta_html = (
                f'<div class="meta-row">'
                f'<span><strong>To:</strong> <code>{_esc(lead_broker["privacy_email"])}</code></span>'
                f'<span><strong>Subject:</strong> <code>{_esc(email_subject)}</code></span>'
                f'</div>'
            )
        parts.append(
            f'    <div class="notice-box">{email_meta_html}'
            f'<label for="notice-{lead["id"]}">{_esc(lbl)}</label>'
            f'<textarea id="notice-{lead["id"]}" readonly>{_esc(notice)}</textarea></div>'
        )

    if lead["channel"] == "federal":
        cmd = format_record_command(handle, group_items, "done")
        hint_action = "done"
    elif lead["channel"] == "state_portal":
        hint_action = "done" if lead["is_voluntary_followup"] else "sent"
        cmd = format_record_command(handle, group_items, hint_action)
    elif lead["status"] in ("broker_confirmed", "verified_absent", "not_found"):
        hint_action = "verified absent"
        cmd = format_record_command(handle, group_items, "verified_absent")
    else:
        hint_action = "sent"
        cmd = format_record_command(handle, group_items, "sent")

    ref_ids = id_tags if is_umbrella else f"#{lead['id']}"
    if mailto_href and lead_broker.get("privacy_email") and any(_is_actionable_email_send(it) for it in group_items):
        parts.append(
            f'    <p class="next-hint"><strong>Want your agent to send this?</strong> Tell your agent '
            f'&ldquo;Send {_esc(ref_ids)}&rdquo; or &ldquo;Send all pending broker emails&rdquo; (your agent previews To/Subject for your OK, then sends via your email skill).</p>'
        )
        fallback_lbl = "Manual fallback (email link &amp; CLI)"
        fallback_body = (
            f'<div class="actions"><a class="btn btn-secondary" href="{_esc(mailto_href)}">'
            f'Compose Email to {_esc(lead_broker["privacy_email"])}</a></div>'
            f'<div class="cmd-box">{_esc(cmd)}</div>'
        )
    else:
        parts.append(
            f'    <p class="next-hint"><strong>Finished or hit a blocker?</strong> Tell your agent '
            f'&ldquo;Mark {_esc(ref_ids)} {_esc(hint_action)}&rdquo; (or report CAPTCHA, SMS, or not found).</p>'
        )
        fallback_lbl = "Terminal command (standalone CLI only)"
        fallback_body = f'<div class="cmd-box">{_esc(cmd)}</div>'

    parts.append(
        f'    <details class="cli-drawer"><summary>{fallback_lbl} &#9662;</summary>'
        f'{fallback_body}</details>\n  </div>\n</details>\n</article>'
    )
    return "\n".join(parts)


def render_html_checklist(
    meta: Dict[str, Any],
    subject: Dict[str, str],
    all_items: Sequence[Dict[str, Any]],
    brokers_by_slug: Dict[str, Dict[str, Any]],
    jurisdictions: Dict[str, Dict[str, Any]],
    warnings: Sequence[str],
    today: datetime.date,
    due_only: bool = False,
    open_alerts: Sequence[Dict[str, Any]] = (),
    resolved_alerts: Sequence[Dict[str, Any]] = (),
) -> str:
    tmpl_path = TEMPLATES_DIR / "checklist.html.tmpl"
    if not tmpl_path.is_file():
        raise KitError(f"Missing HTML template: {tmpl_path}")
    tmpl = string.Template(tmpl_path.read_text(encoding="utf-8"))

    handle, subject_type = meta["handle"], meta["subject_type"]
    jur = resolve_jurisdiction(jurisdictions, meta["state_code"])
    tier_short = {
        "ca_portal_and_broad": "CCPA + CA DROP",
        "opt_out_of_sale_only": "Opt-Out of Sale",
        "voluntary_only": "Voluntary Suppression",
    }.get(jur["tier"], jur["tier"])
    detail = meta.get("assisted_mode") or meta.get("minor_age_band")
    persona_name = {"self": "Self", "assisted_adult": "Assisted Adult", "minor": "Minor"}.get(subject_type, subject_type)
    persona_label = f"{persona_name}" + (f" ({detail})" if detail else "") + f" · {meta['state_code']} ({tier_short})"

    alias = subject["guardian_contact_email"] if subject_type == "minor" else subject["contact_alias"]
    if subject_type == "self":
        from_banner = f'<div class="from-pill"><strong>Verify <code>From:</code></strong> <code>{_esc(alias)}</code></div>'
    elif subject_type == "assisted_adult":
        from_banner = (
            f'<div class="from-pill"><strong>Copy-Only <code>From:</code></strong> <code>{_esc(alias)}</code> '
            '<span class="muted">(never helper email)</span></div>'
        )
    else:
        from_banner = (
            f'<div class="from-pill"><strong>Guardian Copy-Only <code>From:</code></strong> <code>{_esc(alias)}</code></div>'
        )

    visible = sorted([it for it in all_items if (it["is_due"] if due_only else True)], key=priority_sort_key)

    def _is_urgent(it: Dict[str, Any]) -> bool:
        return it["status"] in ("relisted", "needs_human") or bool(it["is_overdue"])

    def _is_cleared(it: Dict[str, Any]) -> bool:
        return it["status"] in ("done", "broker_confirmed", "verified_absent")

    def _is_flight(it: Dict[str, Any]) -> bool:
        return (
            (it["status"] == "sent" and not it["is_overdue"])
            or (it["status"] == "todo" and not it["is_due"])
            or it["status"] == "not_found"
        )

    def _is_live_open(it: Dict[str, Any]) -> bool:
        return (
            not _is_urgent(it)
            and not _is_cleared(it)
            and not _is_flight(it)
            and int(it["active_profile_count"]) > 0
        )

    # KPI & Exposure Breakdown counts across ALL tracked items
    total_cnt = len(all_items)
    relisted_cnt = sum(1 for it in all_items if it["status"] == "relisted")
    overdue_cnt = sum(1 for it in all_items if it["is_overdue"])
    blocker_cnt = sum(1 for it in all_items if it["status"] == "needs_human")
    urgent_cnt = sum(1 for it in all_items if _is_urgent(it))
    live_profile_cnt = sum(int(it["active_profile_count"]) for it in all_items)
    exposed_broker_cnt = sum(1 for it in all_items if int(it["active_profile_count"]) > 0)
    live_open_cnt = sum(1 for it in all_items if _is_live_open(it))
    cleared_cnt = sum(1 for it in all_items if _is_cleared(it))
    in_flight_cnt = sum(1 for it in all_items if _is_flight(it))
    unchecked_cnt = max(0, total_cnt - cleared_cnt - in_flight_cnt - urgent_cnt - live_open_cnt)
    addressed_pct = int(round(((cleared_cnt + in_flight_cnt) / total_cnt) * 100)) if total_cnt else 100

    urgent_parts: List[str] = []
    if relisted_cnt:
        urgent_parts.append(f"{relisted_cnt} relisted")
    if overdue_cnt:
        urgent_parts.append(f"{overdue_cnt} overdue")
    if blocker_cnt:
        urgent_parts.append(f"{blocker_cnt} blocker{'s' if blocker_cnt != 1 else ''}")
    urgent_sub = " · ".join(urgent_parts) if urgent_parts else "None open"

    exposed_sub = (
        f"across {exposed_broker_cnt} broker{'s' if exposed_broker_cnt != 1 else ''}"
        if live_profile_cnt else "0 live URLs"
    )
    deferred_cnt = sum(1 for it in all_items if it["status"] == "todo" and not it["is_due"])
    sent_ok_cnt = sum(1 for it in all_items if it["status"] == "sent" and not it["is_overdue"])
    flight_parts: List[str] = []
    if sent_ok_cnt:
        flight_parts.append(f"{sent_ok_cnt} sent")
    if deferred_cnt:
        flight_parts.append(f"{deferred_cnt} deferred")
    flight_sub = " · ".join(flight_parts) if flight_parts else "None waiting"

    fed_done = sum(1 for it in all_items if it["channel"] in ("federal", "state_portal") and _is_cleared(it))
    broker_done = max(0, cleared_cnt - fed_done)
    removed_profiles_all = [
        (it["broker_name"], p)
        for it in all_items
        for p in it.get("removed_profiles", [])
    ]
    removed_profile_cnt = len(removed_profiles_all)
    resolved_alert_cnt = len(resolved_alerts)
    cleared_parts: List[str] = []
    if fed_done:
        cleared_parts.append(f"{fed_done} freezes")
    if broker_done:
        cleared_parts.append(f"{broker_done} brokers")
    if removed_profile_cnt:
        cleared_parts.append(f"{removed_profile_cnt} URL{'s' if removed_profile_cnt != 1 else ''} removed")
    cleared_sub = " · ".join(cleared_parts) if cleared_parts else f"{addressed_pct}% addressed"

    def pct(n: int, denom: int) -> str:
        return f"{(n / denom * 100):.1f}%" if denom else "0%"

    # Category Breakdown ("Where Exposure Sits")
    cat_specs = [
        (
            "Consumer Scrapers",
            [it for it in all_items if it["channel"] in BROKER_CHANNELS and not it.get("umbrella_group") and not it.get("drop_deferrable")],
            False,
        ),
        (
            "Umbrella Networks",
            [it for it in all_items if it["channel"] in BROKER_CHANNELS and bool(it.get("umbrella_group"))],
            False,
        ),
        (
            "Back-End B2B Brokers",
            [it for it in all_items if it["channel"] in BROKER_CHANNELS and not it.get("umbrella_group") and bool(it.get("drop_deferrable"))],
            False,
        ),
        (
            "Federal Freezes & State Portal",
            [it for it in all_items if it["channel"] in ("federal", "state_portal")],
            True,
        ),
    ]
    cat_rows_html: List[str] = []
    for cat_name, cat_items, is_baseline in cat_specs:
        ctot = len(cat_items)
        if not ctot:
            continue
        c_clr = sum(1 for it in cat_items if _is_cleared(it))
        c_flt = sum(1 for it in cat_items if _is_flight(it))
        c_urg = sum(1 for it in cat_items if _is_urgent(it))
        c_liv = sum(1 for it in cat_items if _is_live_open(it))
        c_opn = max(0, ctot - c_clr - c_flt - c_urg - c_liv)

        bits: List[str] = []
        if c_urg:
            bits.append(f'<span class="stat-alert">{c_urg} urgent</span>')
        if c_liv:
            bits.append(f'<span class="stat-warn">{c_liv} live</span>')
        if c_flt:
            flt_lbl = "deferred/sent" if (not is_baseline and any(it["status"] == "todo" and not it["is_due"] for it in cat_items)) else "in flight"
            bits.append(f"{c_flt} {flt_lbl}")
        clr_lbl = f"{c_clr}/{ctot} active" if is_baseline else f"{c_clr}/{ctot} cleared"
        bits.append(f'<span class="stat-ok">{clr_lbl}</span>' if c_clr == ctot else clr_lbl)

        bar = (
            (f'<div class="seg-ok" style="width:{pct(c_clr, ctot)}"></div>' if c_clr else "")
            + (f'<div class="seg-flight" style="width:{pct(c_flt, ctot)}"></div>' if c_flt else "")
            + (f'<div class="seg-urgent" style="width:{pct(c_urg, ctot)}"></div>' if c_urg else "")
            + (f'<div class="seg-warn" style="width:{pct(c_liv, ctot)}"></div>' if c_liv else "")
            + (f'<div class="seg-open" style="width:{pct(c_opn, ctot)}"></div>' if c_opn else "")
        )
        cat_rows_html.append(
            '<div class="cat-row">'
            f'  <div class="cat-top"><span class="cat-name">{_esc(cat_name)}</span>'
            f'<span class="cat-stats">{" · ".join(bits)}</span></div>'
            f'  <div class="cat-track" aria-hidden="true">{bar}</div>'
            '</div>'
        )

    stats = (
        '<div class="overview-grid">'
        '  <section class="panel" aria-label="Exposure summary">'
        f'    <div class="panel-head"><strong>Exposure Summary</strong><span>{addressed_pct}% addressed · {total_cnt} tracked</span></div>'
        '    <div class="kpi-strip">'
        f'      <div class="kpi-cell"><div class="kpi-label">Urgent</div>'
        f'<div class="kpi-value {"tone-danger" if urgent_cnt else "tone-ok"}">{urgent_cnt}</div>'
        f'<div class="kpi-sub">{_esc(urgent_sub)}</div></div>'
        f'      <div class="kpi-cell"><div class="kpi-label">Live Profiles</div>'
        f'<div class="kpi-value {"tone-warn" if live_profile_cnt else "tone-ok"}">{live_profile_cnt}</div>'
        f'<div class="kpi-sub">{_esc(exposed_sub)}</div></div>'
        f'      <div class="kpi-cell"><div class="kpi-label">In Flight</div>'
        f'<div class="kpi-value tone-accent">{in_flight_cnt}</div>'
        f'<div class="kpi-sub">{_esc(flight_sub)}</div></div>'
        f'      <div class="kpi-cell"><div class="kpi-label">Cleared</div>'
        f'<div class="kpi-value tone-ok">{cleared_cnt}<span class="kpi-denom">/{total_cnt}</span></div>'
        f'<div class="kpi-sub">{_esc(cleared_sub)}</div></div>'
        '    </div>'
        '    <div class="coverage-block">'
        '      <div class="exposure-track" aria-hidden="true">'
        + (f'<div class="seg-ok" style="width:{pct(cleared_cnt, total_cnt)}"></div>' if cleared_cnt else "")
        + (f'<div class="seg-flight" style="width:{pct(in_flight_cnt, total_cnt)}"></div>' if in_flight_cnt else "")
        + (f'<div class="seg-urgent" style="width:{pct(urgent_cnt, total_cnt)}"></div>' if urgent_cnt else "")
        + (f'<div class="seg-warn" style="width:{pct(live_open_cnt, total_cnt)}"></div>' if live_open_cnt else "")
        + (f'<div class="seg-open" style="width:{pct(unchecked_cnt, total_cnt)}"></div>' if unchecked_cnt else "")
        + '      </div>'
        '      <div class="exposure-legend">'
        f'        <span class="legend-item"><span class="dot seg-ok"></span>Cleared ({cleared_cnt})</span>'
        f'        <span class="legend-item"><span class="dot seg-flight"></span>In Flight ({in_flight_cnt})</span>'
        f'        <span class="legend-item"><span class="dot seg-urgent"></span>Urgent ({urgent_cnt})</span>'
        + (f'        <span class="legend-item"><span class="dot seg-warn"></span>Live Open ({live_open_cnt})</span>' if live_open_cnt else "")
        + f'        <span class="legend-item"><span class="dot seg-open"></span>Unchecked ({unchecked_cnt})</span>'
        '      </div>'
        '    </div>'
        '  </section>'
        '  <section class="panel" aria-label="Exposure breakdown by category">'
        '    <div class="panel-head"><strong>Where Exposure Sits</strong><span>By broker category</span></div>'
        f'    <div class="cat-list">{"".join(cat_rows_html)}</div>'
        '  </section>'
        '</div>'
    )

    warn_blocks: List[str] = []
    # Prominent expandable Wins & Data Removed showcase whenever the user has >= 1 win
    cleared_brokers = [it for it in all_items if it["channel"] in BROKER_CHANNELS and _is_cleared(it)]
    cleared_locks = [it for it in all_items if it["channel"] in ("federal", "state_portal") and _is_cleared(it)]
    total_wins = len(cleared_brokers) + len(cleared_locks) + removed_profile_cnt + resolved_alert_cnt
    if total_wins > 0:
        win_pills: List[str] = []
        if removed_profile_cnt:
            win_pills.append(f"{removed_profile_cnt} live profile{'s' if removed_profile_cnt != 1 else ''} taken down")
        if cleared_brokers:
            win_pills.append(f"{len(cleared_brokers)} broker{'s' if len(cleared_brokers) != 1 else ''} removed/suppressed")
        if cleared_locks:
            win_pills.append(f"{len(cleared_locks)} freeze{'s' if len(cleared_locks) != 1 else ''}/portal active")
        if resolved_alert_cnt:
            win_pills.append(f"{resolved_alert_cnt} breach alert{'s' if resolved_alert_cnt != 1 else ''} resolved")

        win_groups: List[str] = []
        if removed_profiles_all:
            lis = "".join(
                f'<li><span class="wins-item-main"><strong>{_esc(bname)}</strong> &middot; <code>{_esc(p["profile_url"])}</code></span>'
                f'<span class="wins-item-meta">Removed</span></li>'
                for bname, p in removed_profiles_all
            )
            win_groups.append(f'<div class="wins-group"><h3>Exposed Profiles Taken Down ({removed_profile_cnt})</h3><ul class="wins-list">{lis}</ul></div>')
        if cleared_brokers:
            lis = "".join(
                f'<li><span class="wins-item-main"><strong>{_esc(it["broker_name"])}</strong>'
                + (f' <span class="muted">· {_esc(it["notes"])}</span>' if it.get("notes") else "")
                + '</span><span class="wins-item-meta">'
                + _esc("Verified Out" if it["status"] == "verified_absent" else "Broker Confirmed")
                + (f' · recheck {_esc(it["next_check_at"])}' if it.get("next_check_at") else "")
                + '</span></li>'
                for it in cleared_brokers
            )
            win_groups.append(f'<div class="wins-group"><h3>Brokers Removed &amp; Suppressed ({len(cleared_brokers)})</h3><ul class="wins-list">{lis}</ul></div>')
        if cleared_locks:
            lis = "".join(
                f'<li><span class="wins-item-main"><strong>{_esc(it["broker_name"])}</strong></span>'
                f'<span class="wins-item-meta">Active'
                + (f' ({_esc(it["last_checked_at"])})' if it.get("last_checked_at") else "")
                + '</span></li>'
                for it in cleared_locks
            )
            win_groups.append(f'<div class="wins-group"><h3>Credit Freezes &amp; Baseline Protections ({len(cleared_locks)})</h3><ul class="wins-list">{lis}</ul></div>')
        if resolved_alerts:
            lis = "".join(
                f'<li><span class="wins-item-main"><strong>{_esc(al["source"])}</strong>: {_esc(al["summary"])}</span>'
                f'<span class="wins-item-meta">Resolved {_esc(al.get("resolved_at") or al["observed_at"])}</span></li>'
                for al in resolved_alerts
            )
            win_groups.append(f'<div class="wins-group"><h3>Resolved Breach &amp; Inbox Alerts ({resolved_alert_cnt})</h3><ul class="wins-list">{lis}</ul></div>')

        warn_blocks.append(
            '<details class="wins-drawer">'
            '  <summary>'
            '    <span class="wins-title">'
            '      <strong>Your Wins &amp; Data Removed</strong>'
            f'      <span class="wins-metrics">{_esc(" · ".join(win_pills))}</span>'
            '    </span>'
            '    <span class="wins-cta">Show all wins &#9662;</span>'
            '  </summary>'
            f'  <div class="wins-body">{"".join(win_groups)}</div>'
            '</details>'
        )

    for w in warnings:
        warn_blocks.append(f'<div class="alert-strip"><strong>Action Required:</strong> {_esc(w)}</div>')
    if subject_type == "minor":
        warn_blocks.append(
            f'<div class="info-strip"><strong>Minor Anti-Seeding Active:</strong> Zero brokers auto-seeded, AI recon disabled, '
            f'search links disabled. Fill in <code>{_esc(GUARDIAN_PLACEHOLDER)}</code> manually before sending.</div>'
        )

    email_clicks = [
        it for it in visible
        if (it["status"] == "needs_human" and it.get("blocker_code") == "email_click")
        or (it.get("requires_email_click") and it["status"] in ("todo", "relisted", "sent", "needs_human"))
    ]
    click_summary = ""
    if email_clicks:
        names = ", ".join(it["broker_name"] for it in email_clicks[:5])
        extra = f" (+{len(email_clicks) - 5} more)" if len(email_clicks) > 5 else ""
        broker_word = "broker" if len(email_clicks) == 1 else "brokers"
        click_summary = (
            f'<p><strong>Verification-Click Reminder:</strong> After you submit, {len(email_clicks)} {broker_word} email a '
            f'verification link that expires quickly (~24h). Check <code>{_esc(alias)}</code> promptly ({_esc(names)}{_esc(extra)}).</p>'
        )

    drawer_title = (
        f"STOP RULES &amp; 24h Verification-Click Reminder ({len(email_clicks)} brokers)"
        if email_clicks else "STOP RULES &amp; Sending Checklist"
    )
    warn_blocks.append(
        '<details class="safety-drawer">'
        f'  <summary><span>{drawer_title}</span><span class="drawer-hint">Expand &#9662;</span></summary>'
        '  <div class="safety-drawer-body">'
        f'    <p><strong>Verify <code>From:</code> before sending:</strong> Confirm every notice is sent from <code>{_esc(alias)}</code> '
        'and check each <code>To:</code> address manually.</p>'
        '    <strong>STOP RULES (Read Before Starting):</strong><ul>'
        + "".join(f"<li>{_esc(rule)}</li>" for rule in STOP_RULES_LINES)
        + f"</ul>{click_summary}</div></details>"
    )

    commercial_todo = [it for it in visible if it["status"] == "todo" and it["is_due"] and it["channel"] in BROKER_CHANNELS]
    comm_groups = group_commercial_items(commercial_todo)
    sections: List[str] = []

    tbl_head_html = (
        '<div class="tbl-head" aria-hidden="true">'
        '<span>Status</span><span>Broker / Network</span><span>Exposure &amp; Signal</span>'
        '<span class="col-right">Window / SLA</span><span class="col-right">Action</span>'
        '</div>'
    )

    def add_section(heading: str, groups: Sequence[Sequence[Dict[str, Any]]], kind: str, collapsed: bool = False) -> None:
        if not groups:
            return
        cards = [_render_html_card(meta, subject, jur, jurisdictions, brokers_by_slug, g, today, kind) for g in groups]
        item_total = sum(len(g) for g in groups)
        count_lbl = f"{item_total} item{'s' if item_total != 1 else ''}"
        table_html = '<div class="table-card">\n' + tbl_head_html + "\n" + "\n".join(cards) + "\n</div>"
        if collapsed:
            sections.append(
                '<details class="section-collapse">'
                f'  <summary><span>{_esc(heading)}</span><span class="section-count">{_esc(count_lbl)} &middot; Expand &#9662;</span></summary>'
                f'  {table_html}'
                '</details>'
            )
        else:
            sections.append(
                '<section class="section">'
                f'  <div class="section-head"><h2>{_esc(heading)}</h2><span class="section-count">{_esc(count_lbl)}</span></div>'
                f'  {table_html}'
                '</section>'
            )

    urgent_items = [
        [it] for it in visible
        if it["status"] in ("relisted", "needs_human") or it["is_overdue"]
    ]
    confirmed_groups = [g for g in comm_groups if any(it["active_profile_count"] > 0 for it in g)]
    has_priorities = bool(urgent_items or confirmed_groups or open_alerts)
    if open_alerts:
        alert_kind_labels = {
            "breach": ("Breach", "badge-relisted"),
            "exposure_alert": ("Exposure Alert", "badge-blocker"),
            "broker_reply": ("Broker Reply", "badge-todo"),
            "relisting": ("Relisting", "badge-relisted"),
        }
        alert_rows: List[str] = []
        for al in open_alerts:
            al_lbl, al_cls = alert_kind_labels.get(al["kind"], (al["kind"], "badge-blocker"))
            al_link = ""
            if al.get("action_url"):
                safe_u = validate_https_href(al["action_url"])
                al_link = (
                    f'<div class="actions"><a class="btn btn-primary" href="{_esc(safe_u)}" '
                    'target="_blank" rel="noopener noreferrer">Open Reference Link</a></div>'
                )
            al_broker = f" · broker: {al['broker_slug']}" if al.get("broker_slug") else ""
            alert_rows.append(
                '<article class="exposure-item"><details class="exposure-row">'
                '  <summary>'
                f'    <div class="col-status"><span class="badge {al_cls}">{_esc(al_lbl)}</span></div>'
                '    <div class="col-broker">'
                f'      <div class="broker-name">{_esc(al["source"])}</div>'
                f'      <div class="broker-meta">Alert #{al["id"]}{_esc(al_broker)}</div>'
                '    </div>'
                f'    <div class="col-signal">{_esc(al["summary"])}</div>'
                f'    <div class="col-window win-warn">{_esc(al["observed_at"])}</div>'
                '    <span class="col-cta">Open &#9662;</span>'
                '  </summary>'
                '  <div class="row-body">'
                f'    <p>{_esc(al["summary"])}</p>{al_link}'
                f'    <p class="next-hint"><strong>Handled this alert?</strong> Tell your agent &ldquo;Resolve alert #{al["id"]}&rdquo;.</p>'
                '  </div>'
                '</details></article>'
            )
        al_cnt = f"{len(open_alerts)} alert{'s' if len(open_alerts) != 1 else ''}"
        sections.append(
            '<section class="section">'
            f'  <div class="section-head"><h2>Breach &amp; Inbox Alerts</h2><span class="section-count">{_esc(al_cnt)}</span></div>'
            f'  <div class="table-card">\n{tbl_head_html}\n' + "\n".join(alert_rows) + '\n</div>'
            '</section>'
        )
    if not has_priorities and subject_type != "minor" and commercial_todo:
        warn_blocks.insert(
            0,
            '<div class="info-strip"><strong>Start Here:</strong> Open this file in Chrome or Safari '
            '(built-in editor previews block external portal links). Ask your agent to run browser lookups and '
            'pre-populate your live exposure, or click any broker row below to open its opt-out page.</div>',
        )
    add_section("Needs Attention", urgent_items, "escalation")
    add_section("Confirmed Live Exposure", confirmed_groups, "confirmed")
    add_section("Follow-Ups & Scheduled Rechecks", [[it] for it in visible if it["is_voluntary_followup"] or (it["is_due"] and it["status"] in ("broker_confirmed", "verified_absent", "not_found"))], "followup")
    add_section("Federal Freezes & State Portal", [[it] for it in visible if it["status"] == "todo" and it["is_due"] and it["channel"] in ("federal", "state_portal")], "baseline")
    add_section(
        "Proactive Broker Suppression Queue" if has_priorities else "Brokers to Check & Suppress",
        [g for g in comm_groups if not any(it["active_profile_count"] > 0 for it in g)],
        "proactive",
        collapsed=has_priorities,
    )
    if not due_only:
        add_section("In Flight & Scheduled", [[it] for it in visible if not it["is_due"] and it["status"] != "done"], "proactive", collapsed=True)
        add_section("Completed", [[it] for it in visible if it["status"] == "done"], "done", collapsed=True)
    if not sections:
        sections.append('<section class="section"><div class="info-strip"><strong>All clear:</strong> No items are currently due.</div></section>')

    return tmpl.substitute(
        page_title=_esc(f"Exposure Dashboard: {handle}"),
        handle=_esc(handle),
        generated_date=_esc(today.isoformat()),
        persona_label=_esc(persona_label),
        from_banner_html=from_banner,
        warning_banners_html="\n".join(warn_blocks),
        summary_stats_html=stats,
        sections_html="\n".join(sections),
        footer_note=_esc(DISCLAIMER_TEXT),
    )


def render_txt_packet(
    meta: Dict[str, Any],
    subject: Dict[str, str],
    all_items: Sequence[Dict[str, Any]],
    brokers_by_slug: Dict[str, Dict[str, Any]],
    jurisdictions: Dict[str, Dict[str, Any]],
    warnings: Sequence[str],
    today: datetime.date,
    due_only: bool = False,
) -> str:
    tmpl_path = TEMPLATES_DIR / "packet.txt.tmpl"
    if not tmpl_path.is_file():
        raise KitError(f"Missing TXT template: {tmpl_path}")
    tmpl = string.Template(tmpl_path.read_text(encoding="utf-8"))

    handle, subject_type = meta["handle"], meta["subject_type"]
    jur = resolve_jurisdiction(jurisdictions, meta["state_code"])
    stop_rules_txt = "STOP RULES:\n" + "\n".join(f"- {rule}" for rule in STOP_RULES_LINES)
    if subject_type == "minor":
        from_banner = (
            f"FROM ADDRESS CHECK: Guardian sends from {subject['guardian_contact_email']}.\n"
            f"Fill in {GUARDIAN_PLACEHOLDER} manually before sending. Never reply with the child's name.\n\n"
            f"{stop_rules_txt}"
        )
    else:
        from_banner = (
            f"FROM ADDRESS CHECK: Send every notice ONLY from {subject['contact_alias']}.\n"
            "Never send from a helper's email. Transfer this file over an end-to-end encrypted channel.\n\n"
            f"{stop_rules_txt}"
        )

    visible = sorted([it for it in all_items if (it["is_due"] if due_only else it["status"] != "done")], key=priority_sort_key)
    comm_todo = [it for it in visible if it["status"] == "todo" and it["is_due"] and it["channel"] in BROKER_CHANNELS]
    comm_ids = {int(it["id"]) for it in comm_todo}
    other = [it for it in visible if int(it["id"]) not in comm_ids]
    high_other = [it for it in other if it["is_due"] and priority_sort_key(it) < (4, 2, "", 0)]
    low_other = [it for it in other if not (it["is_due"] and priority_sort_key(it) < (4, 2, "", 0))]
    groups: List[List[Dict[str, Any]]] = [[it] for it in high_other] + group_commercial_items(comm_todo) + [[it] for it in low_other]

    blocks: List[str] = []
    for grp in groups:
        lead = grp[0]
        lead_broker = brokers_by_slug.get(lead["broker_slug"], {})
        marker = ", ".join(f"#{it['id']}" for it in grp)
        heading = (
            f"[{marker}] {format_umbrella_name(lead['umbrella_group'])} Umbrella"
            if len(grp) > 1 else f"[{marker}] {lead['broker_name']}"
        )
        lines = [heading, f"Status: {lead['status']} | Channel: {lead['channel']}"]
        if lead.get("opt_out_url"):
            lines.append(f"Portal: {lead['opt_out_url']}")
        if lead_broker.get("privacy_email"):
            lines.append(f"To: {lead_broker['privacy_email']}")
            lines.append(f"Subject: {build_mailto_subject(jur, meta['state_code'], lead, len(grp) > 1)}")
        if lead.get("requires_email_click"):
            lines.append("ALERT: Broker emails a verification link that expires quickly (~24h). Check your inbox promptly.")
        if len(grp) > 1:
            lines.append("Covers: " + ", ".join(f"#{it['id']} {it['broker_name']}" for it in grp))
        if lead["channel"] != "state_portal":
            if (lead["is_overdue"] or lead["status"] == "relisted") and jur.get("sla_days") is not None:
                esc_lbl = "File CPPA Complaint (CA)" if meta["state_code"] == "CA" else f"Escalation Link ({meta['state_code']})"
                lines.append(f"{esc_lbl}: {jur['ag_complaint_url']}")
            elif lead["is_voluntary_followup"] or lead["status"] == "relisted":
                lines.append(f"Reference Links: {NAAG_URL} | {FTC_REPORT_URL}")
        if lead["channel"] in BROKER_CHANNELS:
            notice = build_notice_text(meta, subject, jur, grp, today, mode=_notice_mode(lead))
            lines.extend(["--- COPY NOTICE BELOW ---", notice, "--- END NOTICE ---"])
        lines.append("-" * 76)
        blocks.append("\n".join(lines))

    return tmpl.substitute(
        header_title=f"DATA-BROKER-KIT ACTION PACKET ({handle})",
        generated_date=today.isoformat(),
        persona_label=f"{subject_type} ({meta['state_code']} / {jur['tier']})",
        from_address_banner=from_banner,
        warnings_block="\n".join(f"WARNING: {w}" for w in warnings) if warnings else "No staleness or review warnings.",
        reply_instructions=(
            "Reply with short item-number status updates ONLY (no SSN, DOB, or government IDs).\n"
            "Example: '12 sent, 15 sms (needs SMS verification), 18 done, 20 captcha, 21 email_click'."
        ),
        items_block="\n\n".join(blocks) if blocks else "No items currently due.",
        footer_disclaimer=DISCLAIMER_TEXT,
    )


def build_ics_reminder(ics_uid: str, cadence_days: int, today: datetime.date) -> str:
    """Generate a strictly PII-free RFC 5545 calendar reminder with CRLF line endings."""
    next_date = today + datetime.timedelta(days=cadence_days)
    dtstamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//data-broker-kit//Privacy Recheck//EN",
        "CALSCALE:GREGORIAN",
        "BEGIN:VEVENT",
        f"UID:{ics_uid}@data-broker-kit.local",
        f"DTSTAMP:{dtstamp}",
        f"DTSTART;VALUE=DATE:{next_date.strftime('%Y%m%d')}",
        f"RRULE:FREQ=DAILY;INTERVAL={cadence_days}",
        "SUMMARY:Data Broker Removal Recheck",
        "DESCRIPTION:Review due opt-outs and relistings in data-broker-kit.",
        "END:VEVENT",
        "END:VCALENDAR",
    ]
    return "\r\n".join(lines) + "\r\n"


def escape_csv_cell(value: Any) -> str:
    if value is None:
        return ""
    text = ("true" if value else "false") if isinstance(value, bool) else str(value)
    if not text:
        return ""
    if text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    stripped = text.lstrip(" \t\r\n")
    return ("'" + text) if (stripped and stripped[0] in ("=", "+", "-", "@")) else text


# ---------------------------------------------------------------------------
# Subcommand Handlers
# ---------------------------------------------------------------------------

def _prompt_input(prompt: str, default: Optional[str] = None) -> str:
    suffix = f" [{default}]" if default else ""
    try:
        raw = input(f"{prompt}{suffix}: ").strip()
    except EOFError as exc:
        raise KitError("Unexpected EOF while reading interactive input.") from exc
    return raw if raw else (default or "")


def _fold_ics_line(line: str) -> str:
    """Fold RFC 5545 lines to <=75 UTF-8 octets with CRLF + single-space continuations."""
    encoded = line.encode("utf-8")
    if len(encoded) <= 75:
        return line
    chunks: List[str] = []
    cur = ""
    limit = 75
    for ch in line:
        if len((cur + ch).encode("utf-8")) > limit:
            chunks.append(cur)
            cur = " " + ch
            limit = 75
        else:
            cur += ch
    if cur:
        chunks.append(cur)
    return "\r\n".join(chunks)


def _escape_ics_text(text: str) -> str:
    return (
        str(text)
        .replace("\\", "\\\\")
        .replace("\r\n", "\\n")
        .replace("\n", "\\n")
        .replace("\r", "")
        .replace(";", "\\;")
        .replace(",", "\\,")
    )


def build_daily_action_plan(
    all_items: Sequence[Dict[str, Any]],
    open_alerts: Sequence[Dict[str, Any]],
    today: datetime.date,
    include_hardening: bool = False,
    daily_hour: int = 9,
    max_events: int = 60,
) -> List[Dict[str, Any]]:
    """Build a strictly PII-free 1-action-per-day plan ordered by highest exposure impact."""
    if not isinstance(daily_hour, int) or daily_hour < 0 or daily_hour > 23:
        raise KitError("--daily-hour must be an integer between 0 and 23.")
    due_sorted = sorted([it for it in all_items if it["is_due"]], key=priority_sort_key)
    entries: List[Dict[str, Any]] = []

    for al in open_alerts:
        entries.append({
            "title": f"Data Broker Kit: Review {al['kind'].replace('_', ' ')} ({al['source']})",
            "category": "alert",
            "alert_id": int(al["id"]),
            "item_ids": [],
            "opt_out_url": al.get("action_url") or "",
            "note": al["summary"],
        })

    urgent = [it for it in due_sorted if it["status"] in ("relisted", "needs_human") or it["is_overdue"]]
    for it in urgent:
        reason = it.get("blocker_code") or ("overdue" if it["is_overdue"] else it["status"])
        entries.append({
            "title": f"Data Broker Kit: Resolve {it['broker_name']} ({reason})",
            "category": "urgent",
            "item_ids": [int(it["id"])],
            "opt_out_url": it.get("opt_out_url") or "",
            "note": "Check your local dashboard or ask your agent to guide this removal.",
        })

    comm_todo = [it for it in due_sorted if it["status"] == "todo" and it["channel"] in BROKER_CHANNELS]
    comm_groups = group_commercial_items(comm_todo)
    confirmed_groups = [g for g in comm_groups if any(it["active_profile_count"] > 0 for it in g)]
    proactive_groups = [g for g in comm_groups if not any(it["active_profile_count"] > 0 for it in g)]

    def _group_entry(grp: Sequence[Dict[str, Any]], cat: str) -> Dict[str, Any]:
        lead = grp[0]
        is_umb = len(grp) > 1
        label = f"{format_umbrella_name(lead['umbrella_group'])} Umbrella ({len(grp)} sites)" if is_umb else lead["broker_name"]
        ids = [int(it["id"]) for it in grp]
        note = "Open the opt-out page or ask your agent to send/walk through this broker."
        if any(it.get("requires_email_click") for it in grp):
            note += " Click the email confirmation link within 24h."
        return {
            "title": f"Data Broker Kit: Remove {label}",
            "category": cat,
            "item_ids": ids,
            "opt_out_url": lead.get("opt_out_url") or "",
            "note": note,
        }

    for g in confirmed_groups:
        entries.append(_group_entry(g, "confirmed_live"))

    baseline = [it for it in due_sorted if it["status"] == "todo" and it["channel"] in ("state_portal", "federal")]
    baseline.sort(key=lambda x: (0 if x["channel"] == "state_portal" else 1, int(x["id"])))
    for it in baseline:
        entries.append({
            "title": f"Data Broker Kit: Complete {it['broker_name']}",
            "category": "baseline",
            "item_ids": [int(it["id"])],
            "opt_out_url": it.get("opt_out_url") or "",
            "note": "Complete this free baseline lock directly on the official website.",
        })

    followups = [
        it for it in due_sorted
        if it["is_voluntary_followup"] or it["status"] in ("broker_confirmed", "verified_absent", "not_found")
    ]
    for it in followups:
        entries.append({
            "title": f"Data Broker Kit: Recheck {it['broker_name']}",
            "category": "followup",
            "item_ids": [int(it["id"])],
            "opt_out_url": it.get("opt_out_url") or "",
            "note": "Verify your listing has not reappeared and update status.",
        })

    for g in proactive_groups:
        entries.append(_group_entry(g, "proactive"))

    entries = entries[:max_events]
    if include_hardening:
        for h_title, h_url, h_note in OPTIONAL_HARDENING_REMINDERS:
            entries.append({
                "title": f"Security Hardening: {h_title}",
                "category": "hardening",
                "item_ids": [],
                "opt_out_url": h_url,
                "note": h_note,
            })

    scheduled: List[Dict[str, Any]] = []
    for idx, ev in enumerate(entries):
        ev_date = today + datetime.timedelta(days=idx + 1)
        scheduled.append({
            "day": idx + 1,
            "date": ev_date.isoformat(),
            "start_hour": daily_hour,
            "duration_minutes": 15,
            **ev,
        })
    return scheduled


def build_daily_schedule_ics(ics_uid: str, plan: Sequence[Dict[str, Any]], today: datetime.date) -> str:
    """Generate a strictly PII-free RFC 5545 1-action-per-day calendar file with CRLF line endings."""
    dtstamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//data-broker-kit//Daily Action Schedule//EN",
        "CALSCALE:GREGORIAN",
    ]
    for ev in plan:
        d = datetime.date.fromisoformat(ev["date"])
        hh = int(ev["start_hour"])
        dtstart = f"{d.strftime('%Y%m%d')}T{hh:02d}0000"
        dtend = f"{d.strftime('%Y%m%d')}T{hh:02d}1500"
        desc = ev["note"]
        if ev.get("opt_out_url"):
            desc = f"{desc}\nOfficial link: {ev['opt_out_url']}"
        lines.extend([
            "BEGIN:VEVENT",
            _fold_ics_line(f"UID:{ics_uid}-day-{ev['day']}@data-broker-kit.local"),
            f"DTSTAMP:{dtstamp}",
            f"DTSTART:{dtstart}",
            f"DTEND:{dtend}",
            _fold_ics_line("SUMMARY:" + _escape_ics_text(ev["title"])),
            _fold_ics_line("DESCRIPTION:" + _escape_ics_text(desc)),
        ])
        if ev.get("opt_out_url"):
            lines.append(_fold_ics_line("URL:" + validate_https_href(ev["opt_out_url"])))
        lines.append("END:VEVENT")
    lines.append("END:VCALENDAR")
    return "\r\n".join(lines) + "\r\n"


def _is_actionable_email_send(it: Dict[str, Any]) -> bool:
    """Return True only when an email-channel broker item actually needs a notice sent."""
    st = it.get("status")
    if st in ("todo", "relisted"):
        return True
    if it.get("is_overdue") or it.get("is_voluntary_followup"):
        return True
    if st == "needs_human" and it.get("blocker_code") != "email_click":
        return True
    return False


def build_email_queue(
    meta: Dict[str, Any],
    subject: Dict[str, str],
    all_items: Sequence[Dict[str, Any]],
    brokers_by_slug: Dict[str, Dict[str, Any]],
    jurisdictions: Dict[str, Dict[str, Any]],
    today: datetime.date,
) -> List[Dict[str, Any]]:
    """Build verified due email-broker opt-out notices for user-confirmed sending."""
    jur = resolve_jurisdiction(jurisdictions, meta["state_code"])
    due = sorted([it for it in all_items if it["is_due"] and it["channel"] in BROKER_CHANNELS], key=priority_sort_key)
    due_todo = [it for it in due if it["status"] == "todo"]
    other_due = [it for it in due if it["status"] != "todo" and _is_actionable_email_send(it)]
    groups: List[List[Dict[str, Any]]] = [[it] for it in other_due] + group_commercial_items(due_todo)

    queue: List[Dict[str, Any]] = []
    copy_only = meta["subject_type"] in ("assisted_adult", "minor")
    from_alias = subject["guardian_contact_email"] if meta["subject_type"] == "minor" else subject["contact_alias"]
    for grp in groups:
        lead = grp[0]
        lead_broker = brokers_by_slug.get(lead["broker_slug"], {})
        p_email = lead_broker.get("privacy_email")
        if not p_email:
            continue
        norm_to = validate_single_email(p_email, field_name="privacy_email")
        dom = norm_to.split("@", 1)[1].lower()
        allowed = [d.lower() for d in (lead_broker.get("allowed_email_domains") or [])]
        if dom not in allowed:
            continue
        is_umb = len(grp) > 1
        subj_line = build_mailto_subject(jur, meta["state_code"], lead, is_umb)
        body = build_notice_text(meta, subject, jur, grp, today, mode=_notice_mode(lead))
        queue.append({
            "ids": [int(it["id"]) for it in grp],
            "broker_slugs": [it["broker_slug"] for it in grp],
            "broker_name": (
                f"{format_umbrella_name(lead['umbrella_group'])} Umbrella ({len(grp)} sites)"
                if is_umb else lead["broker_name"]
            ),
            "to": norm_to,
            "from_alias": from_alias,
            "subject": subj_line,
            "body": body,
            "requires_email_click": any(it.get("requires_email_click") for it in grp),
            "copy_only": copy_only,
        })
    return queue


def _run_render_pipeline(
    vault_dir: Path,
    conn: sqlite3.Connection,
    meta: Dict[str, Any],
    brokers_by_slug: Dict[str, Dict[str, Any]],
    jurisdictions: Dict[str, Dict[str, Any]],
    today: datetime.date,
    formats: Sequence[str],
    due_only: bool = False,
    pace_daily: bool = False,
    daily_hour: int = 9,
    include_hardening: bool = False,
) -> List[Path]:
    require_writable_vault(meta)
    subject = load_subject_json(vault_dir, meta["subject_type"])
    all_items = enrich_items(conn, brokers_by_slug, today)
    all_alerts = load_alerts(conn, open_only=False)
    open_alerts = [al for al in all_alerts if al["status"] == "open"]
    resolved_alerts = [al for al in all_alerts if al["status"] == "resolved"]
    warnings = compute_warnings(meta, all_items, brokers_by_slug, jurisdictions, today)

    written: List[Path] = []
    if "html" in formats:
        p = vault_dir / "checklist.html"
        atomic_write_text(
            p,
            render_html_checklist(
                meta, subject, all_items, brokers_by_slug, jurisdictions, warnings, today, due_only,
                open_alerts=open_alerts, resolved_alerts=resolved_alerts,
            ),
            "checklist.html",
        )
        written.append(p)
    if "txt" in formats:
        p = vault_dir / "packet.txt"
        atomic_write_text(p, render_txt_packet(meta, subject, all_items, brokers_by_slug, jurisdictions, warnings, today, due_only), "packet.txt")
        written.append(p)
    ics_path = vault_dir / "reminder.ics"
    atomic_write_text(ics_path, build_ics_reminder(meta["ics_uid"], int(meta["cadence_days"]), today), "reminder.ics")
    written.append(ics_path)
    if pace_daily:
        plan = build_daily_action_plan(all_items, open_alerts, today, include_hardening=include_hardening, daily_hour=daily_hour)
        sched_path = vault_dir / "action-schedule.ics"
        if plan:
            atomic_write_text(sched_path, build_daily_schedule_ics(meta["ics_uid"], plan, today), "action-schedule.ics")
            written.append(sched_path)
        elif os.path.lexists(str(sched_path)) and not is_symlink_path(sched_path):
            sched_path.unlink()
    return written


def cmd_init(args: argparse.Namespace) -> int:
    handle = validate_handle(args.vault)
    home_dir, vaults_root, vault_dir = resolve_vault_paths(handle)
    if (vault_dir / "tracker.db").exists() or (vault_dir / "subject.json").exists():
        raise KitError(f"Vault '{handle}' already exists.")
    if args.subject_json is not None and args.subject_json != "-":
        raise KitError("--subject-json only accepts '-' (stdin). Never pass PII as CLI flags.")

    today, now_iso, interactive = get_today(), get_now_utc_iso(), (args.subject_json is None)
    subject_type = args.subject_type or (_prompt_input("Subject type (self, assisted_adult, minor)", "self") if interactive else "self")
    if subject_type not in VALID_SUBJECT_TYPES:
        raise KitError(f"Invalid subject_type: {subject_type!r}")

    assisted_mode = args.assisted_mode
    if subject_type == "assisted_adult":
        assisted_mode = assisted_mode or (_prompt_input("Assisted mode (co_present, remote_txt)", "co_present") if interactive else "co_present")
        if assisted_mode not in VALID_ASSISTED_MODES:
            raise KitError(f"Invalid assisted_mode: {assisted_mode!r}")
    elif assisted_mode is not None:
        raise KitError("--assisted-mode is only valid for assisted_adult vaults.")

    minor_age_band, band_review_month = args.minor_age_band, args.band_review_month
    if subject_type == "minor":
        if not minor_age_band:
            if interactive:
                minor_age_band = _prompt_input("Minor age band (under_13, 13_to_15, 16_to_17)")
            else:
                raise KitError("--minor-age-band is required for minor vaults.")
        if minor_age_band not in VALID_MINOR_BANDS:
            raise KitError(f"Invalid minor_age_band: {minor_age_band!r}")
        default_review = f"{today.year + 1:04d}-{today.month:02d}"
        if band_review_month:
            band_review_month = validate_month_str(band_review_month)
        elif interactive:
            print("Note: Enter a coarse YYYY-MM review month only (never exact birthday).", file=sys.stderr)
            band_review_month = validate_month_str(_prompt_input("Age-band review month (YYYY-MM)", default_review))
        else:
            band_review_month = default_review
    elif minor_age_band is not None or band_review_month is not None:
        raise KitError("--minor-age-band and --band-review-month are only valid for minor vaults.")

    raw_state = args.state or (_prompt_input("US state code (2 letters, e.g. CA, TX, OH)") if interactive else None)
    if not raw_state:
        raise KitError("--state is required when using --subject-json -.")
    state_code = validate_state_code(raw_state)
    cadence_days = validate_cadence_days(args.cadence_days)

    residency_at = now_iso if args.confirm_residency else None
    consent_at = now_iso if args.confirm_consent else None
    if interactive and not residency_at and _prompt_input(f"Confirm residency in {state_code}? (y/n)", "y").lower() in ("y", "yes"):
        residency_at = now_iso
    if interactive and subject_type != "self" and not consent_at and _prompt_input("Confirm permission/guardian authority? (y/n)", "y").lower() in ("y", "yes"):
        consent_at = now_iso

    if args.subject_json == "-":
        raw_stdin = sys.stdin.read()
        if not raw_stdin.strip():
            raise KitError("No JSON received on stdin for --subject-json -.")
        try:
            raw_subject = json.loads(raw_stdin)
        except json.JSONDecodeError as exc:
            raise KitError("Invalid JSON on stdin for --subject-json -.") from exc
    elif subject_type == "minor":
        print("Minor Anti-Seeding Notice: Enter ONLY guardian details and city (never child's name, DOB, or SSN).", file=sys.stderr)
        raw_subject = {
            "guardian_name": _prompt_input("Guardian full name"),
            "guardian_contact_email": _prompt_input("Guardian contact email"),
            "city": _prompt_input("City"),
        }
    else:
        if subject_type == "assisted_adult":
            print("Assisted Adult Notice: Use the subject's own dedicated contact alias (never helper's email).", file=sys.stderr)
        raw_subject = {
            "full_name": _prompt_input("Full name"),
            "city": _prompt_input("City"),
            "contact_alias": _prompt_input("Dedicated contact alias email"),
        }

    subject_data = validate_subject_data(raw_subject, subject_type)
    brokers, brokers_by_slug = load_brokers()
    jurisdictions = load_jurisdictions()

    ensure_secure_dir(home_dir)
    ensure_secure_dir(vaults_root)
    ensure_secure_dir(vault_dir)
    exclude_from_macos_backup(vault_dir)
    atomic_write_text(vault_dir / "subject.json", json.dumps(subject_data, indent=2, ensure_ascii=False) + "\n", "subject.json")

    conn = open_db(vault_dir, must_exist=False)
    try:
        with conn:
            conn.executescript(SCHEMA_SQL)
            conn.execute(
                "INSERT INTO vault_meta (handle, subject_type, assisted_mode, minor_age_band, band_review_month, "
                "state_code, residency_confirmed_at, consent_recorded_at, cadence_days, ics_uid, archived_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                (handle, subject_type, assisted_mode, minor_age_band, band_review_month,
                 state_code, residency_at, consent_at, cadence_days, str(uuid.uuid4())),
            )
            seeded = seed_initial_items(conn, brokers, subject_type, state_code, minor_age_band, now_iso)
            log_event(conn, "vault_init", f"Initialized {subject_type} vault in {state_code}; seeded {seeded} item(s)", timestamp=now_iso)
        meta = load_vault_meta(conn)
        formats = ["html", "txt"] if assisted_mode == "remote_txt" else ["html"]
        written = _run_render_pipeline(vault_dir, conn, meta, brokers_by_slug, jurisdictions, today, formats)
        harden_vault_permissions(vault_dir)
    finally:
        conn.close()
    harden_vault_permissions(vault_dir)

    print(f"Initialized vault '{handle}' ({subject_type}, {state_code}) with {seeded} item(s).")
    if subject_type == "minor":
        print(f"Minor age-band review month set to {band_review_month} (coarse YYYY-MM reminder; never exact birthday).")
    for out_path in written:
        print(f"Generated: {out_path}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    handle = validate_handle(args.vault)
    _, _, vault_dir = resolve_vault_paths(handle)
    if args.limit is not None and args.limit < 1:
        raise KitError("--limit must be a positive integer.")

    today = get_today()
    _, brokers_by_slug = load_brokers()
    jurisdictions = load_jurisdictions()
    conn = open_db(vault_dir, must_exist=True)
    try:
        meta = load_vault_meta(conn)
        all_items = enrich_items(conn, brokers_by_slug, today)
        all_alerts = load_alerts(conn, open_only=False)
    finally:
        conn.close()

    open_alerts = [al for al in all_alerts if al["status"] == "open"]
    resolved_alerts = [al for al in all_alerts if al["status"] == "resolved"]
    jur = resolve_jurisdiction(jurisdictions, meta["state_code"])
    warnings = compute_warnings(meta, all_items, brokers_by_slug, jurisdictions, today)
    summary = {
        "total": len(all_items),
        "due": sum(1 for it in all_items if it["is_due"]),
        "overdue": sum(1 for it in all_items if it["is_overdue"]),
        "voluntary_followup": sum(1 for it in all_items if it["is_voluntary_followup"]),
        "open_alerts": len(open_alerts),
    }
    for st_name in VALID_STATUSES:
        summary[st_name] = sum(1 for it in all_items if it["status"] == st_name)
    wins = {
        "brokers_cleared": sum(1 for it in all_items if it["channel"] in BROKER_CHANNELS and it["status"] in ("broker_confirmed", "verified_absent")),
        "freezes_active": sum(1 for it in all_items if it["channel"] in ("federal", "state_portal") and it["status"] == "done"),
        "profiles_removed": sum(int(it["removed_profile_count"]) for it in all_items),
        "alerts_resolved": len(resolved_alerts),
    }

    filtered = sorted([it for it in all_items if (it["is_due"] if args.due else True)], key=priority_sort_key)
    if args.limit is not None:
        filtered = filtered[: args.limit]
    redacted_items = [{k: it[k] for k in STATUS_ITEM_FIELDS} for it in filtered]

    payload = {
        "handle": meta["handle"], "subject_type": meta["subject_type"],
        "assisted_mode": meta["assisted_mode"], "minor_age_band": meta["minor_age_band"],
        "band_review_month": meta["band_review_month"], "state_code": meta["state_code"],
        "jurisdiction_tier": jur["tier"], "cadence_days": meta["cadence_days"],
        "archived_at": meta["archived_at"], "today": today.isoformat(),
        "warnings": warnings, "summary": summary, "wins": wins, "alerts": open_alerts, "items": redacted_items,
    }
    if args.json:
        # Compact 1-line-per-item JSON so status output stays concise and never truncates.
        head_kv = {k: v for k, v in payload.items() if k not in ("items", "alerts")}
        out_lines = ["{"]
        for k, v in head_kv.items():
            out_lines.append(f"  {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)},")
        out_lines.append("  \"alerts\": [" + ("" if not open_alerts else "\n" + ",\n".join("    " + json.dumps(a, ensure_ascii=False) for a in open_alerts) + "\n  ") + "],")
        out_lines.append("  \"items\": [" + ("" if not redacted_items else "\n" + ",\n".join("    " + json.dumps(it, ensure_ascii=False) for it in redacted_items) + "\n  ") + "]")
        out_lines.append("}")
        print("\n".join(out_lines))
        return 0

    hdr = f"Vault: {meta['handle']} | Persona: {meta['subject_type']} | State: {meta['state_code']} ({jur['tier']}) | Today: {today.isoformat()}"
    print(hdr + (" | ARCHIVED" if meta["archived_at"] else ""))
    print(
        f"Summary: total={summary['total']} due={summary['due']} relisted={summary['relisted']} "
        f"overdue={summary['overdue']} followup={summary['voluntary_followup']} needs_human={summary['needs_human']} done={summary['done']}"
    )
    for w in warnings:
        print(f"WARNING: {w}")
    if not redacted_items:
        print("No matching items.")
        return 0
    print(f"{'ID':>4}  {'STATUS':<16}  {'CHANNEL':<14}  {'BROKER':<24}  {'PROFILES':>8}  {'DUE/CHECK':<10}  FLAGS")
    print("-" * 92)
    for it in redacted_items:
        flags = [f for f in ("OVERDUE" if it["is_overdue"] else "", "FOLLOWUP" if it["is_voluntary_followup"] else "",
                             f"BLOCKER:{it['blocker_code']}" if it["blocker_code"] else "") if f]
        when = it["due_at"] or it["next_check_at"] or "-"
        print(f"{it['id']:>4}  {it['status']:<16}  {it['channel']:<14}  {it['broker_slug'][:24]:<24}  {it['active_profile_count']:>8}  {when:<10}  {','.join(flags)}")
    return 0


def _read_url_file(url_file: str) -> List[str]:
    if url_file == "-":
        raw = sys.stdin.read()
    else:
        path = Path(url_file)
        if is_symlink_path(path):
            raise KitError("Refusing symlink for --url-file.")
        if not path.is_file():
            raise KitError(f"--url-file not found: {url_file}")
        if path.stat().st_size > MAX_URL_FILE_BYTES:
            raise KitError(f"--url-file exceeds maximum size ({MAX_URL_FILE_BYTES} bytes).")
        raw = path.read_text(encoding="utf-8")
    urls = [line for line in raw.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not urls:
        raise KitError("No URLs found in --url-file.")
    return urls


def _parse_ids_csv(raw_ids: str) -> List[int]:
    parts = [p.strip() for p in raw_ids.split(",")]
    if not parts or any(not p or not p.isdigit() or int(p) < 1 for p in parts):
        raise KitError("--ids must be a comma-separated list of positive integers (e.g. 1,2,3).")
    seen: set = set()
    return [int(p) for p in parts if not (int(p) in seen or seen.add(int(p)))]


def _validate_ref_and_notes(ref_raw: Optional[str], notes_raw: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    ref_val: Optional[str] = None
    if ref_raw is not None:
        if not isinstance(ref_raw, str):
            raise KitError("--ref must be a string.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in ref_raw):
            raise KitError("--ref must not contain CR/LF or control characters.")
        ref_val = ref_raw.strip()
        if len(ref_val) > MAX_REF_LENGTH:
            raise KitError(f"--ref exceeds {MAX_REF_LENGTH} characters.")
        validate_dlp_text(ref_val, "--ref")

    notes_val: Optional[str] = None
    if notes_raw is not None:
        if not isinstance(notes_raw, str):
            raise KitError("--notes must be a string.")
        if "\x00" in notes_raw:
            raise KitError("--notes must not contain NUL bytes.")
        notes_val = notes_raw.strip()
        if len(notes_val) > MAX_NOTES_LENGTH:
            raise KitError(f"--notes exceeds {MAX_NOTES_LENGTH} characters.")
        validate_dlp_text(notes_val, "--notes")
    return ref_val, notes_val


def _apply_record_entry(
    conn: sqlite3.Connection,
    meta: Dict[str, Any],
    handle: str,
    brokers_by_slug: Dict[str, Dict[str, Any]],
    jurisdictions: Dict[str, Dict[str, Any]],
    today: datetime.date,
    now_iso: str,
    *,
    item_id_arg: Optional[int],
    ids_arg: Optional[List[int]],
    broker_arg: Optional[str],
    status_arg: Optional[str],
    blocker_arg: Optional[str],
    raw_urls: List[str],
    ref_raw: Optional[str],
    notes_raw: Optional[str],
) -> Tuple[List[str], int]:
    if sum(1 for x in (item_id_arg is not None, ids_arg is not None, broker_arg is not None) if x) != 1:
        raise KitError("Specify exactly one of item, ids, or broker.")
    if ids_arg is not None and raw_urls:
        raise KitError("--ids is mutually exclusive with URL ingestion; use --item or --broker for URLs.")
    if not any([status_arg, raw_urls, ref_raw is not None, notes_raw is not None]):
        raise KitError("Specify at least one of status, urls, ref, or notes.")
    if blocker_arg and status_arg != "needs_human":
        raise KitError("--blocker may only be used with --status needs_human.")
    if status_arg == "needs_human" and not blocker_arg:
        raise KitError("--status needs_human requires --blocker.")
    if raw_urls and status_arg in ("verified_absent", "not_found", "done"):
        raise KitError(f"Cannot combine URLs with --status {status_arg!r}.")

    ref_val, notes_val = _validate_ref_and_notes(ref_raw, notes_raw)

    targets: List[Dict[str, Any]] = []
    if item_id_arg is not None:
        row = conn.execute("SELECT * FROM items WHERE id = ?", (int(item_id_arg),)).fetchone()
        if row is None:
            raise KitError(f"Item #{item_id_arg} not found in vault '{handle}'.")
        targets.append(dict(row))
    elif ids_arg is not None:
        for iid in ids_arg:
            row = conn.execute("SELECT * FROM items WHERE id = ?", (int(iid),)).fetchone()
            if row is None:
                raise KitError(f"Item #{iid} not found in vault '{handle}'.")
            targets.append(dict(row))
    elif broker_arg is not None:
        slug = str(broker_arg).strip().lower()
        row = conn.execute("SELECT * FROM items WHERE broker_slug = ?", (slug,)).fetchone()
        if row is not None:
            targets.append(dict(row))
        else:
            broker = brokers_by_slug.get(slug)
            if broker is None:
                raise KitError(f"Unknown broker slug: {slug!r}")
            if meta["subject_type"] == "minor" and broker["channel"] not in BROKER_CHANNELS:
                raise KitError(f"Cannot lazily create non-broker entry {slug!r} on a minor vault.")
            if meta["subject_type"] != "minor":
                if broker.get("minor_only"):
                    raise KitError(f"Minor-only entry {slug!r} cannot be added to an adult vault.")
                if broker["channel"] == "state_portal" and meta["state_code"] != "CA":
                    raise KitError("CA DROP (cppa-drop) is only available for CA vaults.")
            new_id = insert_item(conn, broker, now_iso, ignore=False)
            log_event(conn, "item_created", f"Lazily created item for {broker['slug']}", new_id, now_iso)
            targets.append(dict(conn.execute("SELECT * FROM items WHERE id = ?", (new_id,)).fetchone()))

    validated_profiles: List[Tuple[str, str]] = []
    if raw_urls:
        broker = brokers_by_slug.get(targets[0]["broker_slug"])
        if broker is None:
            raise KitError(f"Bundled broker missing for {targets[0]['broker_slug']!r}.")
        validated_profiles = [validate_profile_url(u, broker) for u in raw_urls]

    summaries: List[str] = []
    for item in targets:
        effective_status = status_arg
        if validated_profiles:
            for dom, norm_url in validated_profiles:
                existing = conn.execute("SELECT item_id FROM item_profiles WHERE profile_url = ?", (norm_url,)).fetchone()
                if existing is not None and int(existing["item_id"]) != int(item["id"]):
                    raise KitError(f"Profile URL already belongs to item #{existing['item_id']}.")
                conn.execute(
                    "INSERT INTO item_profiles (item_id, domain, profile_url, status, last_seen_at) "
                    "VALUES (?, ?, ?, 'active', ?) "
                    "ON CONFLICT(profile_url) DO UPDATE SET status='active', last_seen_at=excluded.last_seen_at",
                    (item["id"], dom, norm_url, today.isoformat()),
                )
            log_event(conn, "profiles_recorded", f"Recorded {len(validated_profiles)} active profile URL(s)", item["id"], now_iso)
            if effective_status is None:
                if item["status"] == "not_found":
                    effective_status = "todo"
                elif item["status"] in ("broker_confirmed", "verified_absent"):
                    effective_status = "relisted"

        final_status = (
            apply_status_transition(
                conn, meta, item, effective_status,
                blocker_arg if effective_status == "needs_human" else None,
                brokers_by_slug, jurisdictions, today, now_iso,
            )
            if effective_status is not None else item["status"]
        )
        if ref_val is not None or notes_val is not None:
            conn.execute(
                "UPDATE items SET confirmation_ref=?, notes=?, updated_at=? WHERE id=?",
                (ref_val if ref_val is not None else item["confirmation_ref"],
                 notes_val if notes_val is not None else item["notes"], now_iso, item["id"]),
            )
            log_event(conn, "metadata_updated", "Updated confirmation reference and/or notes", item["id"], now_iso)
        summaries.append(f"#{item['id']} ({item['broker_slug']}) -> {final_status}")
    return summaries, len(validated_profiles)


def cmd_record(args: argparse.Namespace) -> int:
    handle = validate_handle(args.vault)
    _, _, vault_dir = resolve_vault_paths(handle)
    today, now_iso = get_today(), get_now_utc_iso()
    _, brokers_by_slug = load_brokers()
    jurisdictions = load_jurisdictions()

    if args.batch_json is not None:
        if args.batch_json != "-":
            raise KitError("--batch-json only accepts '-' (stdin).")
        if any([args.status, args.blocker, args.url_file, args.ref is not None, args.notes is not None]):
            raise KitError("Cannot combine --batch-json with --status, --blocker, --url-file, --ref, or --notes.")
        raw_batch = sys.stdin.read(MAX_URL_FILE_BYTES + 1)
        if len(raw_batch.encode("utf-8")) > MAX_URL_FILE_BYTES:
            raise KitError(f"Batch JSON exceeds {MAX_URL_FILE_BYTES} bytes.")
        try:
            entries = json.loads(raw_batch)
        except json.JSONDecodeError as exc:
            raise KitError(f"Invalid --batch-json payload: {exc}") from exc
        if not isinstance(entries, list) or not entries or len(entries) > 200:
            raise KitError("--batch-json payload must be a non-empty JSON array of up to 200 entries.")

        conn = open_db(vault_dir, must_exist=True)
        try:
            meta = load_vault_meta(conn)
            require_writable_vault(meta)
            all_summaries: List[str] = []
            total_urls = 0
            with conn:
                for idx, entry in enumerate(entries):
                    if not isinstance(entry, dict):
                        raise KitError(f"Batch entry #{idx + 1} must be a JSON object.")
                    raw_ids = entry.get("ids")
                    parsed_ids: Optional[List[int]] = None
                    if raw_ids is not None:
                        if isinstance(raw_ids, str):
                            parsed_ids = _parse_ids_csv(raw_ids)
                        elif isinstance(raw_ids, list) and raw_ids and all(isinstance(x, int) and x > 0 for x in raw_ids):
                            parsed_ids = list(dict.fromkeys(raw_ids))
                        else:
                            raise KitError(f"Batch entry #{idx + 1} has invalid 'ids'.")
                    raw_urls_field = entry.get("urls") or []
                    if not isinstance(raw_urls_field, list) or not all(isinstance(u, str) for u in raw_urls_field):
                        raise KitError(f"Batch entry #{idx + 1} 'urls' must be a list of strings.")
                    sums, u_cnt = _apply_record_entry(
                        conn, meta, handle, brokers_by_slug, jurisdictions, today, now_iso,
                        item_id_arg=entry.get("item"),
                        ids_arg=parsed_ids,
                        broker_arg=entry.get("broker"),
                        status_arg=entry.get("status"),
                        blocker_arg=entry.get("blocker"),
                        raw_urls=[u.strip() for u in raw_urls_field if u.strip()],
                        ref_raw=entry.get("ref"),
                        notes_raw=entry.get("notes"),
                    )
                    all_summaries.extend(sums)
                    total_urls += u_cnt
            formats = ["html", "txt"] if meta.get("assisted_mode") == "remote_txt" else ["html"]
            written = _run_render_pipeline(vault_dir, conn, meta, brokers_by_slug, jurisdictions, today, formats)
            harden_vault_permissions(vault_dir)
        finally:
            conn.close()
        harden_vault_permissions(vault_dir)

        print("Recorded updates: " + "; ".join(all_summaries))
        if total_urls:
            print(f"Active profile URL(s) upserted: {total_urls}")
        for out_path in written:
            print(f"Rendered: {out_path}")
        return 0

    raw_urls = _read_url_file(args.url_file) if args.url_file else []
    parsed_ids = _parse_ids_csv(args.ids) if args.ids is not None else None
    conn = open_db(vault_dir, must_exist=True)
    try:
        meta = load_vault_meta(conn)
        require_writable_vault(meta)
        with conn:
            summaries, url_count = _apply_record_entry(
                conn, meta, handle, brokers_by_slug, jurisdictions, today, now_iso,
                item_id_arg=args.item,
                ids_arg=parsed_ids,
                broker_arg=args.broker,
                status_arg=args.status,
                blocker_arg=args.blocker,
                raw_urls=raw_urls,
                ref_raw=args.ref,
                notes_raw=args.notes,
            )
        harden_vault_permissions(vault_dir)
    finally:
        conn.close()
    harden_vault_permissions(vault_dir)

    print("Recorded updates: " + "; ".join(summaries))
    if url_count:
        print(f"Active profile URL(s) upserted: {url_count}")
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    handle = validate_handle(args.vault)
    _, _, vault_dir = resolve_vault_paths(handle)
    today = get_today()
    _, brokers_by_slug = load_brokers()
    jurisdictions = load_jurisdictions()
    conn = open_db(vault_dir, must_exist=True)
    try:
        meta = load_vault_meta(conn)
        if args.format == "email-queue":
            require_writable_vault(meta)
            subject = load_subject_json(vault_dir, meta["subject_type"])
            all_items = enrich_items(conn, brokers_by_slug, today)
            queue = build_email_queue(meta, subject, all_items, brokers_by_slug, jurisdictions, today)
            print(json.dumps({"vault": handle, "subject_type": meta["subject_type"], "count": len(queue), "emails": queue}, indent=2, ensure_ascii=False))
            return 0

        written = _run_render_pipeline(
            vault_dir, conn, meta, brokers_by_slug, jurisdictions, today,
            [args.format], bool(args.due_only),
            pace_daily=bool(args.pace_daily),
            daily_hour=int(args.daily_hour),
            include_hardening=bool(args.include_hardening),
        )
        plan: Optional[List[Dict[str, Any]]] = None
        if args.pace_daily and args.json:
            all_items = enrich_items(conn, brokers_by_slug, today)
            open_alerts = load_alerts(conn, open_only=True)
            plan = build_daily_action_plan(
                all_items, open_alerts, today,
                include_hardening=bool(args.include_hardening),
                daily_hour=int(args.daily_hour),
            )
        harden_vault_permissions(vault_dir)
    finally:
        conn.close()
    harden_vault_permissions(vault_dir)

    if args.json:
        out_doc: Dict[str, Any] = {
            "vault": handle,
            "rendered": [str(p) for p in written],
        }
        if plan is not None:
            out_doc["schedule_ics"] = str(vault_dir / "action-schedule.ics") if plan else None
            out_doc["count"] = len(plan)
            out_doc["events"] = plan
        print(json.dumps(out_doc, indent=2, ensure_ascii=False))
        return 0
    for path in written:
        print(f"Rendered: {path}")
    return 0


def cmd_alert(args: argparse.Namespace) -> int:
    handle = validate_handle(args.vault)
    _, _, vault_dir = resolve_vault_paths(handle)
    today, now_iso = get_today(), get_now_utc_iso()
    _, brokers_by_slug = load_brokers()
    jurisdictions = load_jurisdictions()

    if args.alert_action == "list":
        conn = open_db(vault_dir, must_exist=True)
        try:
            load_vault_meta(conn)
            alerts = load_alerts(conn, open_only=not bool(args.all))
        finally:
            conn.close()
        if args.json:
            print(json.dumps({"vault": handle, "count": len(alerts), "alerts": alerts}, indent=2, ensure_ascii=False))
            return 0
        if not alerts:
            print("No matching alerts.")
            return 0
        for al in alerts:
            print(f"#{al['id']} [{al['status']}] ({al['kind']}) {al['source']} ({al['observed_at']}): {al['summary']}")
        return 0

    if args.alert_action == "add":
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in args.source):
            raise KitError("--source must not contain control characters.")
        source = args.source.strip()
        if not source or len(source) > MAX_ALERT_SOURCE_LENGTH:
            raise KitError(f"--source must be 1..{MAX_ALERT_SOURCE_LENGTH} characters.")
        validate_dlp_text(source, "--source")

        if any((ord(ch) < 32 and ch not in ("\t", "\n", "\r")) or ord(ch) == 127 for ch in args.summary):
            raise KitError("--summary must not contain control characters.")
        summary = " ".join(args.summary.split()).strip()
        if not summary or len(summary) > MAX_ALERT_SUMMARY_LENGTH:
            raise KitError(f"--summary must be 1..{MAX_ALERT_SUMMARY_LENGTH} characters.")
        validate_dlp_text(summary, "--summary")

        action_url: Optional[str] = None
        if args.url:
            validate_dlp_text(args.url, "--url")
            action_url = validate_https_href(args.url)
        broker_slug: Optional[str] = None
        if args.broker:
            broker_slug = args.broker.strip().lower()
            if broker_slug not in brokers_by_slug:
                raise KitError(f"Unknown broker slug: {broker_slug!r}")

        conn = open_db(vault_dir, must_exist=True)
        try:
            meta = load_vault_meta(conn)
            require_writable_vault(meta)
            with conn:
                ensure_alerts_table(conn)
                existing = conn.execute(
                    "SELECT id FROM alerts WHERE status='open' AND kind=? AND source=? AND summary=? LIMIT 1",
                    (args.kind, source, summary),
                ).fetchone()
                if existing is not None:
                    alert_id = int(existing["id"])
                    created = False
                else:
                    cur = conn.execute(
                        "INSERT INTO alerts (kind, source, summary, broker_slug, action_url, observed_at, status, resolved_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, 'open', NULL, ?)",
                        (args.kind, source, summary, broker_slug, action_url, today.isoformat(), now_iso),
                    )
                    alert_id = int(cur.lastrowid)
                    created = True
                    log_event(conn, "alert_added", f"Added {args.kind} alert #{alert_id} from {source}", timestamp=now_iso)
            formats = ["html", "txt"] if meta.get("assisted_mode") == "remote_txt" else ["html"]
            written = _run_render_pipeline(vault_dir, conn, meta, brokers_by_slug, jurisdictions, today, formats)
            harden_vault_permissions(vault_dir)
        finally:
            conn.close()
        harden_vault_permissions(vault_dir)
        verb = "Added" if created else "Already open"
        print(f"{verb} alert #{alert_id} ({args.kind}, {source}).")
        for p in written:
            print(f"Rendered: {p}")
        return 0

    if args.alert_action == "resolve":
        conn = open_db(vault_dir, must_exist=True)
        try:
            meta = load_vault_meta(conn)
            require_writable_vault(meta)
            with conn:
                ensure_alerts_table(conn)
                row = conn.execute("SELECT * FROM alerts WHERE id = ?", (args.id,)).fetchone()
                if row is None:
                    raise KitError(f"Alert #{args.id} not found in vault '{handle}'.")
                conn.execute(
                    "UPDATE alerts SET status='resolved', resolved_at=?, updated_at=? WHERE id=?",
                    (today.isoformat(), now_iso, args.id),
                )
                log_event(conn, "alert_resolved", f"Resolved alert #{args.id}", timestamp=now_iso)
            formats = ["html", "txt"] if meta.get("assisted_mode") == "remote_txt" else ["html"]
            written = _run_render_pipeline(vault_dir, conn, meta, brokers_by_slug, jurisdictions, today, formats)
            harden_vault_permissions(vault_dir)
        finally:
            conn.close()
        harden_vault_permissions(vault_dir)
        print(f"Resolved alert #{args.id}.")
        for p in written:
            print(f"Rendered: {p}")
        return 0

    raise KitError(f"Unsupported alert action: {args.alert_action!r}")


def cmd_update(args: argparse.Namespace) -> int:
    handle = validate_handle(args.vault)
    _, _, vault_dir = resolve_vault_paths(handle)
    if args.subject_json is not None and args.subject_json != "-":
        raise KitError("--subject-json only accepts '-' (stdin). Never pass PII as CLI flags.")
    if not any([args.cadence_days is not None, args.state is not None, args.confirm_residency,
                args.minor_age_band is not None, args.band_review_month is not None,
                args.graduate_to_adult, args.subject_json is not None]):
        raise KitError("Specify at least one update option.")
    if args.state is not None and not args.confirm_residency:
        raise KitError("--state requires --confirm-residency.")

    today, now_iso = get_today(), get_now_utc_iso()
    brokers, brokers_by_slug = load_brokers()
    jurisdictions = load_jurisdictions()
    raw_subject_override: Optional[Any] = None
    if args.subject_json == "-":
        raw_in = sys.stdin.read(MAX_URL_FILE_BYTES + 1)
        if len(raw_in.encode("utf-8")) > MAX_URL_FILE_BYTES:
            raise KitError(f"Subject JSON exceeds {MAX_URL_FILE_BYTES} bytes.")
        try:
            raw_subject_override = json.loads(raw_in)
        except json.JSONDecodeError as exc:
            raise KitError(f"Invalid JSON from --subject-json -: {exc}") from exc

    conn = open_db(vault_dir, must_exist=True)
    written: List[Path] = []
    try:
        meta = load_vault_meta(conn)
        require_writable_vault(meta)
        changes: List[str] = []
        subject_data: Optional[Dict[str, str]] = None
        if raw_subject_override is not None:
            subject_data = validate_subject_data(raw_subject_override, meta["subject_type"])
        with conn:
            if args.cadence_days is not None:
                cad = validate_cadence_days(args.cadence_days)
                conn.execute("UPDATE vault_meta SET cadence_days = ? WHERE handle = ?", (cad, handle))
                log_event(conn, "update_cadence", f"Updated cadence_days to {cad}", timestamp=now_iso)
                changes.append(f"cadence_days={cad}")

            if args.state is not None:
                old_state, new_state = meta["state_code"], validate_state_code(args.state)
                conn.execute("UPDATE vault_meta SET state_code=?, residency_confirmed_at=? WHERE handle=?", (new_state, now_iso, handle))
                log_event(conn, "update_state", f"Updated state_code {old_state}->{new_state}", timestamp=now_iso)
                changes.append(f"state_code={new_state}")
                if old_state != "CA" and new_state == "CA" and meta["subject_type"] != "minor":
                    drop = brokers_by_slug.get("cppa-drop")
                    if drop and insert_item(conn, drop, now_iso, ignore=True) is not None:
                        log_event(conn, "seed_state_portal", "Seeded cppa-drop after moving into CA", timestamp=now_iso)
                        changes.append("seeded=cppa-drop")
                if old_state == "CA" and new_state != "CA":
                    cleared = 0
                    for trow in conn.execute("SELECT id, broker_slug FROM items WHERE status='todo' AND next_check_at IS NOT NULL"):
                        if brokers_by_slug.get(trow["broker_slug"], {}).get("drop_deferrable"):
                            conn.execute("UPDATE items SET next_check_at=NULL, updated_at=? WHERE id=?", (now_iso, trow["id"]))
                            cleared += 1
                    if cleared:
                        log_event(conn, "clear_drop_deferrals", f"Cleared pending DROP deferrals on {cleared} item(s)", timestamp=now_iso)
                        changes.append(f"cleared_drop_deferrals={cleared}")
            elif args.confirm_residency:
                conn.execute("UPDATE vault_meta SET residency_confirmed_at=? WHERE handle=?", (now_iso, handle))
                log_event(conn, "confirm_residency", "Recorded residency confirmation", timestamp=now_iso)
                changes.append("residency_confirmed=true")

            if args.minor_age_band is not None:
                if meta["subject_type"] != "minor":
                    raise KitError("--minor-age-band is only valid for minor vaults.")
                conn.execute("UPDATE vault_meta SET minor_age_band=? WHERE handle=?", (args.minor_age_band, handle))
                seeded = sum(
                    1 for b in brokers
                    if args.minor_age_band in (b.get("minor_federal_bands") or [])
                    and insert_item(conn, b, now_iso, ignore=True) is not None
                )
                log_event(conn, "update_minor_band", f"Updated minor_age_band to {args.minor_age_band}; seeded {seeded}", timestamp=now_iso)
                changes.append(f"minor_age_band={args.minor_age_band} (+{seeded} seeded)")

            if args.band_review_month is not None:
                if meta["subject_type"] != "minor":
                    raise KitError("--band-review-month is only valid for minor vaults.")
                month_val = validate_month_str(args.band_review_month)
                conn.execute("UPDATE vault_meta SET band_review_month=? WHERE handle=?", (month_val, handle))
                log_event(conn, "update_review_month", f"Updated band_review_month to {month_val}", timestamp=now_iso)
                changes.append(f"band_review_month={month_val}")

            if args.graduate_to_adult:
                if meta["subject_type"] != "minor":
                    raise KitError("--graduate-to-adult is only valid for minor vaults.")
                conn.execute("UPDATE vault_meta SET archived_at=? WHERE handle=?", (now_iso, handle))
                log_event(conn, "graduate_to_adult", "Archived minor vault upon adult graduation", timestamp=now_iso)
                changes.append(f"archived_at={now_iso}")

            if subject_data is not None:
                atomic_write_text(
                    vault_dir / "subject.json",
                    json.dumps(subject_data, indent=2, ensure_ascii=False) + "\n",
                    "subject.json",
                )
                log_event(conn, "subject_updated", "Updated subject.json fields", timestamp=now_iso)
                changes.append("subject=updated")
        if raw_subject_override is not None and not args.graduate_to_adult:
            meta = load_vault_meta(conn)
            formats = ["html", "txt"] if meta.get("assisted_mode") == "remote_txt" else ["html"]
            written = _run_render_pipeline(vault_dir, conn, meta, brokers_by_slug, jurisdictions, today, formats)
        harden_vault_permissions(vault_dir)
    finally:
        conn.close()
    harden_vault_permissions(vault_dir)

    print(f"Updated vault '{handle}': {', '.join(changes)}")
    for p in written:
        print(f"Rendered: {p}")
    if args.graduate_to_adult:
        print(
            "Next step: Initialize a fresh adult vault with your adult contact alias:\n"
            f"  python3 {CLI_NAME} init --vault <new_adult_handle> --subject-type self --state {meta['state_code']}"
        )
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    handle = validate_handle(args.vault)
    _, _, vault_dir = resolve_vault_paths(handle)
    out_path = Path(args.out)
    validate_path_jail(out_path, label="--out", check_parent_symlink=True)

    today = get_today()
    _, brokers_by_slug = load_brokers()
    conn = open_db(vault_dir, must_exist=True)
    try:
        meta = load_vault_meta(conn)
        items = enrich_items(conn, brokers_by_slug, today)
        events = [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY id ASC").fetchall()]
    finally:
        conn.close()

    subject_data = load_subject_json(vault_dir, meta["subject_type"]) if args.include_subject else None
    if args.format == "json":
        doc: Dict[str, Any] = {
            "exported_at": get_now_utc_iso(),
            "vault_meta": meta,
            "items": [{k: it[k] for k in JSON_EXPORT_FIELDS} for it in items],
            "events": events,
        }
        if subject_data is not None:
            doc["subject"] = subject_data
        content = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    else:
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_ALL)
        headers = list(CSV_EXPORT_FIELDS) + (["subject_name", "subject_city", "subject_contact"] if subject_data else [])
        writer.writerow(headers)
        subj_cols: List[str] = []
        if subject_data is not None:
            subj_cols = (
                [subject_data["guardian_name"], subject_data["city"], subject_data["guardian_contact_email"]]
                if meta["subject_type"] == "minor"
                else [subject_data["full_name"], subject_data["city"], subject_data["contact_alias"]]
            )
        for it in items:
            row = [it[k] for k in CSV_EXPORT_FIELDS] + subj_cols
            writer.writerow([escape_csv_cell(v) for v in row])
        content = buf.getvalue()

    atomic_write_text(out_path, content, label="--out")
    print(f"Exported vault '{handle}' ({args.format}) to: {out_path}")
    return 0


# ---------------------------------------------------------------------------
# CLI Argument Parser & Entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=CLI_NAME,
        description="Local-first, zero-dependency US data-broker removal checklist and tracker.",
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize a new isolated vault and render initial files.")
    p_init.add_argument("--vault", required=True, help="Vault handle (^[a-z0-9_-]{1,32}$).")
    p_init.add_argument("--subject-json", default=None, help="Read subject JSON strictly from stdin using '-'.")
    p_init.add_argument("--subject-type", choices=VALID_SUBJECT_TYPES, default=None)
    p_init.add_argument("--assisted-mode", choices=VALID_ASSISTED_MODES, default=None)
    p_init.add_argument("--state", default=None, help="2-letter US state/territory code.")
    p_init.add_argument("--cadence-days", type=int, default=DEFAULT_CADENCE_DAYS)
    p_init.add_argument("--minor-age-band", choices=VALID_MINOR_BANDS, default=None)
    p_init.add_argument("--band-review-month", default=None, help="Coarse YYYY-MM review reminder (never exact DOB).")
    p_init.add_argument("--confirm-residency", action="store_true")
    p_init.add_argument("--confirm-consent", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_status = sub.add_parser("status", help="Show redacted vault status (zero PII or vault paths).")
    p_status.add_argument("--vault", required=True)
    p_status.add_argument("--due", action="store_true")
    p_status.add_argument("--limit", type=int, default=None)
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=cmd_status)

    p_record = sub.add_parser("record", help="Record status changes, blockers, profile URLs, refs, or notes.")
    p_record.add_argument("--vault", required=True)
    grp = p_record.add_mutually_exclusive_group(required=True)
    grp.add_argument("--item", type=int, default=None)
    grp.add_argument("--ids", default=None, help="Comma-separated item IDs (e.g. 1,2,3).")
    grp.add_argument("--broker", default=None, help="Broker slug (supports lazy creation on minor vaults).")
    grp.add_argument("--batch-json", default=None, help="Read a JSON array of updates from stdin ('-') and auto-render.")
    p_record.add_argument("--status", choices=VALID_STATUSES, default=None)
    p_record.add_argument("--blocker", choices=VALID_BLOCKERS, default=None)
    p_record.add_argument("--url-file", default=None, help="Path to HTTPS URLs file or '-' for stdin.")
    p_record.add_argument("--ref", default=None)
    p_record.add_argument("--notes", default=None)
    p_record.set_defaults(func=cmd_record)

    p_render = sub.add_parser("render", help="Render zero-JS HTML checklist, packet, daily calendar .ics, or email queue.")
    p_render.add_argument("--vault", required=True)
    p_render.add_argument("--format", choices=("html", "txt", "email-queue"), default="html")
    p_render.add_argument("--due-only", action="store_true")
    p_render.add_argument("--pace-daily", action="store_true", help="Generate PII-free 1-action-per-day action-schedule.ics.")
    p_render.add_argument("--daily-hour", type=int, default=9, help="Local start hour (0-23) for daily reminders.")
    p_render.add_argument("--include-hardening", action="store_true", help="Append 3 optional basic security hardening reminders.")
    p_render.add_argument("--json", action="store_true", help="Emit machine-readable schedule JSON (zero subject PII).")
    p_render.set_defaults(func=cmd_render)

    p_alert = sub.add_parser("alert", help="Track data breaches, inbox exposure alerts, and broker replies.")
    alert_sub = p_alert.add_subparsers(dest="alert_action", required=True)
    p_al_add = alert_sub.add_parser("add", help="Record an open breach or inbox alert (DLP-filtered).")
    p_al_add.add_argument("--vault", required=True)
    p_al_add.add_argument("--kind", choices=VALID_ALERT_KINDS, required=True)
    p_al_add.add_argument("--source", required=True)
    p_al_add.add_argument("--summary", required=True)
    p_al_add.add_argument("--broker", default=None)
    p_al_add.add_argument("--url", default=None)
    p_al_add.set_defaults(func=cmd_alert)
    p_al_list = alert_sub.add_parser("list", help="List tracked breach and inbox alerts.")
    p_al_list.add_argument("--vault", required=True)
    p_al_list.add_argument("--all", action="store_true")
    p_al_list.add_argument("--json", action="store_true")
    p_al_list.set_defaults(func=cmd_alert)
    p_al_res = alert_sub.add_parser("resolve", help="Mark an alert resolved and re-render.")
    p_al_res.add_argument("--vault", required=True)
    p_al_res.add_argument("--id", type=int, required=True)
    p_al_res.set_defaults(func=cmd_alert)

    p_update = sub.add_parser("update", help="Update vault cadence, state residency, subject details, minor band, or graduate.")
    p_update.add_argument("--vault", required=True)
    p_update.add_argument("--subject-json", default=None, help="Update subject.json strictly from stdin using '-'.")
    p_update.add_argument("--cadence-days", type=int, default=None)
    p_update.add_argument("--state", default=None)
    p_update.add_argument("--confirm-residency", action="store_true")
    p_update.add_argument("--minor-age-band", choices=VALID_MINOR_BANDS, default=None)
    p_update.add_argument("--band-review-month", default=None)
    p_update.add_argument("--graduate-to-adult", action="store_true")
    p_update.set_defaults(func=cmd_update)

    p_export = sub.add_parser("export", help="Export vault data to a jailed JSON or CSV file.")
    p_export.add_argument("--vault", required=True)
    p_export.add_argument("--out", required=True)
    p_export.add_argument("--format", choices=("json", "csv"), default="json")
    p_export.add_argument("--include-subject", action="store_true")
    p_export.set_defaults(func=cmd_export)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except Exception:
                pass
    apply_secure_umask()
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except KitError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
