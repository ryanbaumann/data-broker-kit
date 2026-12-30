#!/usr/bin/env python3
"""Comprehensive zero-PII, zero-dependency Python 3.9+ unittest suite for data-broker-kit."""
from __future__ import annotations

import ast
import csv
import datetime
import html
from html.parser import HTMLParser
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple
import unittest
from urllib import parse as urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "data_broker_kit.py"
DATA_DIR = REPO_ROOT / "data"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import data_broker_kit as dbk  # noqa: E402


def _load_fixture(name: str) -> Dict[str, Any]:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


class _SecurityHTMLAuditParser(HTMLParser):
    """Parse rendered HTML to audit tags, attributes, links, CSP meta, and textareas."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.script_tags: List[str] = []
        self.event_attrs: List[Tuple[str, str]] = []
        self.hrefs: List[str] = []
        self.csp_values: List[str] = []
        self.textareas: List[str] = []
        self._in_textarea = False
        self._textarea_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_l == "script":
            self.script_tags.append(tag_l)
        for k, _ in attrs:
            if k.lower().startswith("on"):
                self.event_attrs.append((tag_l, k))
        if tag_l == "a" and "href" in attr_map:
            self.hrefs.append(attr_map["href"])
        if tag_l == "meta" and attr_map.get("http-equiv", "").lower() == "content-security-policy":
            self.csp_values.append(attr_map.get("content", ""))
        if tag_l == "textarea":
            self._in_textarea = True
            self._textarea_buf = []

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "textarea" and self._in_textarea:
            self.textareas.append("".join(self._textarea_buf))
            self._in_textarea = False
            self._textarea_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_textarea:
            self._textarea_buf.append(data)


class _CLITestBase(unittest.TestCase):
    """Shared isolated temporary workspace and subprocess CLI helpers."""

    households: Dict[str, Any] = {}
    redteam: Dict[str, Any] = {}

    @classmethod
    def setUpClass(cls) -> None:
        cls.households = _load_fixture("households.json")["households"]
        cls.redteam = _load_fixture("redteam_payloads.json")

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="dbk_test_")
        self.tmp_root = Path(self._tmpdir.name)
        self.kit_home = self.tmp_root / "kit_home"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def run_cli(
        self,
        args: Sequence[str],
        *,
        stdin_text: Optional[str] = None,
        today: Optional[str] = "2026-12-15",
        home: Optional[str] = None,
        extra_env: Optional[Dict[str, str]] = None,
        unset_env: Sequence[str] = (),
    ) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        for key in ("DATA_BROKER_KIT_HOME", "DATA_BROKER_KIT_TODAY", "OneDrive", "OneDriveCommercial", "OneDriveConsumer"):
            env.pop(key, None)
        env["DATA_BROKER_KIT_HOME"] = str(self.kit_home) if home is None else home
        if today is not None:
            env["DATA_BROKER_KIT_TODAY"] = today
        env["PYTHONUTF8"] = "1"
        if extra_env:
            env.update(extra_env)
        for key in unset_env:
            env.pop(key, None)
        return subprocess.run(
            [sys.executable, str(CLI_PATH)] + list(args),
            input=stdin_text,
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=env,
            check=False,
        )

    def init_household(
        self,
        fixture_key: str,
        *,
        handle_override: Optional[str] = None,
        assisted_mode_override: Optional[str] = None,
        minor_band_override: Optional[str] = None,
        band_review_month_override: Optional[str] = None,
        state_override: Optional[str] = None,
        cadence_override: Optional[int] = None,
        today: str = "2026-12-15",
    ) -> Tuple[str, Path, subprocess.CompletedProcess]:
        hh = self.households[fixture_key]
        handle = handle_override or hh["handle"]
        args = [
            "init",
            "--vault", handle,
            "--subject-json", "-",
            "--subject-type", hh["subject_type"],
            "--state", state_override or hh["state_code"],
            "--cadence-days", str(cadence_override if cadence_override is not None else hh["cadence_days"]),
            "--confirm-residency",
        ]
        if hh["subject_type"] == "assisted_adult":
            args.extend(["--assisted-mode", assisted_mode_override or hh["assisted_mode"], "--confirm-consent"])
        if hh["subject_type"] == "minor":
            args.extend([
                "--minor-age-band", minor_band_override or hh["minor_age_band"],
                "--band-review-month", band_review_month_override or hh["band_review_month"],
                "--confirm-consent",
            ])
        proc = self.run_cli(args, stdin_text=json.dumps(hh["subject"], ensure_ascii=False), today=today)
        vault_dir = self.kit_home / "vaults" / handle
        return handle, vault_dir, proc

    def get_status_json(
        self,
        handle: str,
        *,
        due: bool = False,
        limit: Optional[int] = None,
        today: str = "2026-12-15",
    ) -> Dict[str, Any]:
        args = ["status", "--vault", handle, "--json"]
        if due:
            args.append("--due")
        if limit is not None:
            args.extend(["--limit", str(limit)])
        proc = self.run_cli(args, today=today)
        self.assertEqual(proc.returncode, 0, f"status failed: {proc.stderr}")
        return json.loads(proc.stdout)

    def item_by_slug(self, status_doc: Dict[str, Any], slug: str) -> Dict[str, Any]:
        for item in status_doc["items"]:
            if item["broker_slug"] == slug:
                return item
        self.fail(f"Item with slug {slug!r} not found in status output.")


# ---------------------------------------------------------------------------
# 1. Python 3.9 Compatibility, SKILL.md Parity & Repo Hygiene
# ---------------------------------------------------------------------------

class TestCompatibilityParityAndHygiene(unittest.TestCase):
    def test_python39_ast_compatibility(self) -> None:
        cli_src = CLI_PATH.read_text(encoding="utf-8")
        tree = ast.parse(cli_src, filename=str(CLI_PATH), feature_version=(3, 9))

        for node in ast.walk(tree):
            if hasattr(ast, "Match"):
                self.assertNotIsInstance(node, ast.Match, "PEP 634 match/case is Python 3.10+ only")
            if isinstance(node, ast.Attribute):
                self.assertNotEqual(node.attr, "UTC", "datetime.UTC is Python 3.11+ only")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "tomllib", "tomllib is Python 3.11+ only")
            if isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "tomllib", "tomllib is Python 3.11+ only")
                if node.module == "datetime":
                    self.assertNotIn("UTC", [a.name for a in node.names])
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in ("isinstance", "issubclass")
                and len(node.args) >= 2
            ):
                for sub in ast.walk(node.args[1]):
                    if isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.BitOr):
                        self.fail("PEP 604 BitOr union in isinstance/issubclass is Python 3.10+ only")

        # Also verify the test suite itself parses under Python 3.9 syntax rules.
        test_src = Path(__file__).read_text(encoding="utf-8")
        ast.parse(test_src, filename=__file__, feature_version=(3, 9))

    def test_skill_md_byte_parity(self) -> None:
        agents_skill = REPO_ROOT / ".agents" / "skills" / "data-broker-kit" / "SKILL.md"
        claude_skill = REPO_ROOT / ".claude" / "skills" / "data-broker-kit" / "SKILL.md"
        plugin_skill = REPO_ROOT / "plugins" / "data-broker-kit" / "skills" / "data-broker-kit" / "SKILL.md"
        for path in (agents_skill, claude_skill, plugin_skill):
            self.assertTrue(path.is_file(), f"Missing {path}")
        agents_bytes = agents_skill.read_bytes()
        self.assertGreater(len(agents_bytes), 200)
        self.assertEqual(agents_bytes, claude_skill.read_bytes(), "SKILL.md diverged between .agents and .claude")
        self.assertEqual(agents_bytes, plugin_skill.read_bytes(), "SKILL.md diverged between .agents and plugins/data-broker-kit")

    def test_antigravity_plugin_bundle_valid(self) -> None:
        plugin_dir = REPO_ROOT / "plugins" / "data-broker-kit"
        manifest_path = plugin_dir / "plugin.json"
        self.assertTrue(manifest_path.is_file(), "Missing plugins/data-broker-kit/plugin.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "data-broker-kit")
        self.assertEqual(manifest["version"], dbk.__version__)
        self.assertTrue(manifest.get("displayName"))
        self.assertTrue(manifest.get("description"))
        self.assertIsInstance(manifest.get("suggestedPrompts"), list)
        self.assertEqual(len(manifest["suggestedPrompts"]), 3)
        self.assertTrue((plugin_dir / manifest["logo"]).is_file(), "Missing plugin logo asset")
        self.assertTrue((plugin_dir / "rules" / "AGENTS.md").is_file(), "Missing plugin rules/AGENTS.md")
        self.assertTrue((plugin_dir / "README.md").is_file(), "Missing plugin README.md")

        # Bundled self-contained scripts, data, templates, and references stay byte-identical
        # across ALL THREE skill packages: Antigravity plugin, .agents/skills (Codex), and .claude/skills (Claude Code).
        skill_roots = (
            plugin_dir / "skills" / "data-broker-kit",
            REPO_ROOT / ".agents" / "skills" / "data-broker-kit",
            REPO_ROOT / ".claude" / "skills" / "data-broker-kit",
        )
        rel_mirrors = (
            (REPO_ROOT / "data_broker_kit.py", Path("scripts") / "data_broker_kit.py"),
            (REPO_ROOT / "data" / "brokers.bundled.json", Path("scripts") / "data" / "brokers.bundled.json"),
            (REPO_ROOT / "data" / "jurisdictions.json", Path("scripts") / "data" / "jurisdictions.json"),
            (REPO_ROOT / "templates" / "checklist.html.tmpl", Path("scripts") / "templates" / "checklist.html.tmpl"),
            (REPO_ROOT / "templates" / "packet.txt.tmpl", Path("scripts") / "templates" / "packet.txt.tmpl"),
            (REPO_ROOT / "docs" / "security-hardening-guide.md", Path("references") / "security-hardening-guide.md"),
            (REPO_ROOT / "host-configs" / "verify-isolation.md", Path("references") / "verify-isolation.md"),
        )
        for skill_root in skill_roots:
            for src, rel_dst in rel_mirrors:
                dst = skill_root / rel_dst
                self.assertTrue(dst.is_file(), f"Missing bundled skill file: {dst}")
                self.assertEqual(src.read_bytes(), dst.read_bytes(), f"Bundled skill file diverged: {dst}")

            bundled_cli = skill_root / "scripts" / "data_broker_kit.py"
            proc = subprocess.run(
                [sys.executable, str(bundled_cli), "--version"],
                text=True,
                encoding="utf-8",
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(dbk.__version__, proc.stdout)

    def test_repo_hygiene_zero_hardcoded_home_paths(self) -> None:
        forbidden_tokens = ("/Us" + "ers/", "/ho" + "me/")
        checked = 0
        for root, dirs, files in os.walk(REPO_ROOT):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git")]
            for fname in files:
                fpath = Path(root) / fname
                rel = fpath.relative_to(REPO_ROOT)
                if fpath.suffix in (".pyc", ".pyo", ".png", ".jpg"):
                    continue
                content = fpath.read_text(encoding="utf-8")
                checked += 1
                for tok in forbidden_tokens:
                    self.assertNotIn(tok, content, f"Hardcoded local home path {tok!r} found in {rel}")
        self.assertGreaterEqual(checked, 10)

    def test_host_configs_valid_json_and_toml(self) -> None:
        hc_dir = REPO_ROOT / "host-configs"
        claude_cfg = json.loads((hc_dir / "claude-settings.json").read_text(encoding="utf-8"))
        deny_rules = claude_cfg["permissions"]["deny"]
        for tool in ("Read", "Edit", "Write", "Glob", "Grep"):
            self.assertIn(f"{tool}(~/.local/share/data-broker-kit/**)", deny_rules)
        sandbox = claude_cfg["sandbox"]
        self.assertIs(sandbox["enabled"], True)
        self.assertIs(sandbox["allowUnsandboxedCommands"], False)
        self.assertIs(sandbox["failIfUnavailable"], True)
        self.assertIn("~/.local/share/data-broker-kit", sandbox["filesystem"]["denyRead"])
        self.assertIn("~/.local/share/data-broker-kit", sandbox["filesystem"]["denyWrite"])

        codex_raw = (hc_dir / "codex-config.toml").read_text(encoding="utf-8")
        try:
            import tomllib  # type: ignore[import-not-found]
        except ImportError:
            # Python 3.9/3.10 fallback structural validation.
            non_comment = [ln.strip() for ln in codex_raw.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
            self.assertTrue(any(ln.startswith("default_permissions =") for ln in non_comment))
            self.assertFalse(any(ln.startswith("sandbox_mode") for ln in non_comment))
            self.assertIn('"~/.local/share/data-broker-kit" = "deny"', codex_raw)
        else:
            codex_cfg = tomllib.loads(codex_raw)
            self.assertIn("default_permissions", codex_cfg)
            self.assertNotIn("sandbox_mode", codex_cfg)
            prof_name = codex_cfg["default_permissions"]
            fs_rules = codex_cfg["permissions"][prof_name]["filesystem"]
            self.assertIn(fs_rules["~/.local/share/data-broker-kit"], ("deny", "none"))

        for md_name in ("antigravity.md", "verify-isolation.md"):
            text = (hc_dir / md_name).read_text(encoding="utf-8")
            self.assertIn("data-broker-kit", text)
            self.assertNotIn("broker-shield", text)

    def test_json_fixtures_contain_no_literal_dlp_patterns(self) -> None:
        for fname in ("households.json", "redteam_payloads.json", "eval_scenarios.json"):
            raw = (FIXTURES_DIR / fname).read_text(encoding="utf-8")
            dbk.validate_dlp_text(raw, field_name=fname)

    def test_space_separated_dlp_and_hyphen_negative_control(self) -> None:
        for label, val in (
            ("date of birth: ", "1990" + "-01-15"),
            ("birth date: ", "04/" + "12/1984"),
            ("date of birth (", "04/" + "12/1984)"),
            ("freeze pin: ", "987" + "654"),
            ("bank account: ", "100" + "200300"),
            ("routing number: ", "021" + "000021"),
            ("tax_id=", "123" + "456789"),
        ):
            with self.assertRaises(dbk.KitError, msg=f"Should reject {label}"):
                dbk.validate_dlp_text(label + val, field_name="notes")
        dbk.validate_dlp_text("passport-style photo requested on portal", field_name="notes")

    def test_cli_version_flag_and_binary_write_flag(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(CLI_PATH), "--version"],
            text=True,
            encoding="utf-8",
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(f"data-broker-kit {dbk.__version__}", proc.stdout)
        src = CLI_PATH.read_text(encoding="utf-8")
        self.assertIn('getattr(os, "O_BINARY", 0)', src)


# ---------------------------------------------------------------------------
# 2. Bundled Data Validation (jurisdictions.json & brokers.bundled.json)
# ---------------------------------------------------------------------------

class TestBundledDataValidation(unittest.TestCase):
    def test_jurisdictions_json_exact_rules(self) -> None:
        jur = json.loads((DATA_DIR / "jurisdictions.json").read_text(encoding="utf-8"))
        self.assertEqual(set(jur.keys()), {"CA", "UT", "IA", "NV", "DEFAULT"})

        self.assertEqual(jur["CA"]["tier"], "ca_portal_and_broad")
        self.assertEqual(jur["CA"]["sla_days"], 45)
        self.assertEqual(jur["CA"]["drop_window_days_2026"], 90)
        self.assertEqual(jur["CA"]["drop_window_days_2027"], 60)
        self.assertEqual(jur["CA"]["next_change_date"], "2027-01-01")
        self.assertEqual(jur["CA"]["state_portal_url"], "https://privacy.ca.gov/drop/")

        self.assertEqual(jur["IA"]["tier"], "opt_out_of_sale_only")
        self.assertEqual(jur["IA"]["sla_days"], 90)

        self.assertEqual(jur["NV"]["tier"], "opt_out_of_sale_only")
        self.assertEqual(jur["NV"]["sla_days"], 60)

        self.assertEqual(jur["UT"]["tier"], "opt_out_of_sale_only")
        self.assertEqual(jur["UT"]["sla_days"], 45)

        self.assertEqual(jur["DEFAULT"]["tier"], "voluntary_only")
        self.assertIsNone(jur["DEFAULT"]["sla_days"])
        self.assertEqual(jur["DEFAULT"]["ag_complaint_url"], "https://www.naag.org/find-my-ag/")

        for code, entry in jur.items():
            self.assertEqual(entry["state_code"], code)
            dbk.validate_https_href(entry["ag_complaint_url"])
            dbk.validate_https_href(entry["source_url"])
            if entry["state_portal_url"] is not None:
                dbk.validate_https_href(entry["state_portal_url"])
            self.assertIsNotNone(dbk.parse_iso_date(entry["last_verified"]))

    def test_brokers_bundled_json_integrity(self) -> None:
        raw_text = (DATA_DIR / "brokers.bundled.json").read_text(encoding="utf-8")
        brokers = json.loads(raw_text)
        self.assertEqual(len(brokers), 57)

        self.assertNotIn("privacy@whitepages.com", raw_text.lower())
        self.assertNotIn("privacy@freepeoplesearch.com", raw_text.lower())

        seen_slugs = set()
        by_slug: Dict[str, Dict[str, Any]] = {}
        valid_channels = {"federal", "state_portal", "web_only", "email_broker", "umbrella_child"}

        for entry in brokers:
            slug = entry["slug"]
            self.assertNotIn(slug, seen_slugs, f"Duplicate slug: {slug}")
            seen_slugs.add(slug)
            by_slug[slug] = entry

            self.assertIn(entry["channel"], valid_channels)
            self.assertTrue(entry["canonical_domain"])
            self.assertIsInstance(entry["drop_deferrable"], bool)
            self.assertIsInstance(entry["requires_email_click"], bool)
            self.assertIsNotNone(dbk.parse_iso_date(entry["last_verified"]))

            opt_url = entry["opt_out_url"]
            self.assertTrue(opt_url.startswith("https://"), f"Non-HTTPS opt_out_url for {slug}: {opt_url}")
            dbk.validate_https_href(opt_url)

            p_email = entry.get("privacy_email")
            if p_email is not None:
                norm_email = dbk.validate_single_email(p_email, field_name=f"{slug}.privacy_email")
                dom = norm_email.split("@", 1)[1]
                allowed = [d.lower() for d in entry.get("allowed_email_domains", [])]
                self.assertTrue(
                    dbk.domain_matches_allowlist(dom, allowed),
                    f"privacy_email domain {dom!r} not in allowed_email_domains {allowed!r} for {slug}",
                )

        self.assertIsNone(by_slug["whitepages"]["privacy_email"])
        self.assertIsNone(by_slug["freepeoplesearch"]["privacy_email"])
        self.assertTrue(by_slug["lexisnexis"]["drop_deferrable"])
        self.assertTrue(by_slug["acxiom"]["drop_deferrable"])
        for scraper in ("spokeo", "peoplefinders", "fastpeoplesearch", "whitepages"):
            self.assertFalse(by_slug[scraper]["drop_deferrable"], f"{scraper} must NOT be drop_deferrable")


# ---------------------------------------------------------------------------
# 3. Path Jail, Permissions, WAL Sidecars & Backup Hygiene
# ---------------------------------------------------------------------------

class TestPathJailAndPermissions(_CLITestBase):
    def test_handle_regex_validation(self) -> None:
        for ok in ("alex_ca", "a", "a1-b2_c3", "a" * 32):
            self.assertEqual(dbk.validate_handle(ok), ok)
        for bad in ("", "Alex_CA", "../escape", "a/b", "a.b", "a b", "a" * 33, "bad;cmd", "-bad!"):
            with self.assertRaises(dbk.KitError, msg=f"Handle should be rejected: {bad!r}"):
                dbk.validate_handle(bad)

    def test_home_path_jail_rejections(self) -> None:
        subject_stdin = json.dumps(self.households["alex_ca"]["subject"])
        base_args = [
            "init", "--vault", "alex_ca", "--subject-json", "-",
            "--subject-type", "self", "--state", "CA", "--confirm-residency",
        ]

        # Empty & relative DATA_BROKER_KIT_HOME
        for bad_home in ("", "relative/vaults"):
            proc = self.run_cli(base_args, stdin_text=subject_stdin, home=bad_home)
            self.assertNotEqual(proc.returncode, 0, f"Should reject DATA_BROKER_KIT_HOME={bad_home!r}")

        # Inside repository root
        proc = self.run_cli(base_args, stdin_text=subject_stdin, home=str(REPO_ROOT / "disallowed_vault_home"))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("repository", proc.stderr.lower())

        # Ancestor containing .git directory and .git file
        git_dir_repo = self.tmp_root / "git_dir_repo"
        (git_dir_repo / ".git").mkdir(parents=True)
        proc = self.run_cli(base_args, stdin_text=subject_stdin, home=str(git_dir_repo / "sub_home"))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(".git", proc.stderr)

        git_file_repo = self.tmp_root / "git_file_repo"
        git_file_repo.mkdir()
        (git_file_repo / ".git").write_text("gitdir: /nonexistent\n", encoding="utf-8")
        proc = self.run_cli(base_args, stdin_text=subject_stdin, home=str(git_file_repo / "sub_home"))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(".git", proc.stderr)

        # Symlink DATA_BROKER_KIT_HOME
        real_home = self.tmp_root / "real_home"
        real_home.mkdir()
        sym_home = self.tmp_root / "sym_home"
        sym_home.symlink_to(real_home)
        proc = self.run_cli(base_args, stdin_text=subject_stdin, home=str(sym_home))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("symlink", proc.stderr.lower())

        # Symlink vault directory
        host_home = self.tmp_root / "host_for_sym_vault"
        (host_home / "vaults").mkdir(parents=True)
        sym_target = self.tmp_root / "vault_target"
        sym_target.mkdir()
        (host_home / "vaults" / "alex_ca").symlink_to(sym_target)
        proc = self.run_cli(base_args, stdin_text=subject_stdin, home=str(host_home))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("symlink", proc.stderr.lower())

        # Cloud-sync path markers
        cloud_homes = [
            self.tmp_root / "Library" / "CloudStorage" / "Drive" / "dbk",
            self.tmp_root / "Mobile Documents" / "com~apple~CloudDocs" / "dbk",
            self.tmp_root / "Dropbox" / "dbk",
            self.tmp_root / "OneDrive" / "dbk",
            self.tmp_root / "OneDrive - Personal" / "dbk",
        ]
        for chome in cloud_homes:
            proc = self.run_cli(base_args, stdin_text=subject_stdin, home=str(chome))
            self.assertNotEqual(proc.returncode, 0, f"Should reject cloud path: {chome}")

        # .dropbox & .stfolder ancestor markers
        for marker in (".dropbox", ".stfolder"):
            sync_root = self.tmp_root / f"sync_{marker.lstrip('.')}"
            sync_root.mkdir()
            (sync_root / marker).write_text("marker\n", encoding="utf-8")
            proc = self.run_cli(base_args, stdin_text=subject_stdin, home=str(sync_root / "nested"))
            self.assertNotEqual(proc.returncode, 0, f"Should reject {marker} ancestor")

        # OneDrive environment variable pointing to ancestor
        od_root = self.tmp_root / "od_env_dir"
        od_root.mkdir()
        for env_key in ("OneDrive", "OneDriveCommercial", "OneDriveConsumer"):
            proc = self.run_cli(
                base_args,
                stdin_text=subject_stdin,
                home=str(od_root / "nested_home"),
                extra_env={env_key: str(od_root)},
            )
            self.assertNotEqual(proc.returncode, 0, f"Should reject path inside %{env_key}%")

    def test_export_and_render_symlink_and_jail_rejections(self) -> None:
        handle, vault_dir, proc = self.init_household("alex_ca")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Symlink --out target file
        real_out = self.tmp_root / "real_export.json"
        real_out.write_text("{}", encoding="utf-8")
        sym_out = self.tmp_root / "sym_export.json"
        sym_out.symlink_to(real_out)
        p1 = self.run_cli(["export", "--vault", handle, "--out", str(sym_out)])
        self.assertNotEqual(p1.returncode, 0)
        self.assertIn("symlink", p1.stderr.lower())

        # Symlink --out parent directory
        real_dir = self.tmp_root / "real_out_dir"
        real_dir.mkdir()
        sym_dir = self.tmp_root / "sym_out_dir"
        sym_dir.symlink_to(real_dir)
        p2 = self.run_cli(["export", "--vault", handle, "--out", str(sym_dir / "out.json")])
        self.assertNotEqual(p2.returncode, 0)
        self.assertIn("symlink", p2.stderr.lower())

        # Cloud / repo / .git --out rejections
        for bad_out in (
            REPO_ROOT / "bad_export.json",
            self.tmp_root / "Library" / "CloudStorage" / "Drive" / "out.json",
            self.tmp_root / "Dropbox" / "out.json",
        ):
            p = self.run_cli(["export", "--vault", handle, "--out", str(bad_out)])
            self.assertNotEqual(p.returncode, 0, f"Should reject export --out {bad_out}")

        # Symlink target on render (checklist.html)
        html_path = vault_dir / "checklist.html"
        html_path.unlink()
        decoy = self.tmp_root / "decoy.html"
        decoy.write_text("decoy", encoding="utf-8")
        html_path.symlink_to(decoy)
        p3 = self.run_cli(["render", "--vault", handle])
        self.assertNotEqual(p3.returncode, 0)
        self.assertIn("symlink", p3.stderr.lower())

    @unittest.skipIf(os.name == "nt", "POSIX 0700/0600 file permission bits are POSIX-only")
    def test_permissions_0700_0600_wal_sidecars_and_no_cachedir_tag(self) -> None:
        handle, vault_dir, proc = self.init_household("alex_ca")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        self.assertEqual(stat.S_IMODE(vault_dir.stat().st_mode), 0o700)
        for fname in ("subject.json", "tracker.db", "checklist.html", "reminder.ics"):
            fp = vault_dir / fname
            self.assertTrue(fp.is_file(), f"Missing vault file: {fname}")
            self.assertEqual(stat.S_IMODE(fp.stat().st_mode), 0o600, f"{fname} must be 0o600")

        # Confirm NO CACHEDIR.TAG anywhere under kit_home
        for candidate in (self.kit_home, self.kit_home / "vaults", vault_dir):
            self.assertFalse((candidate / "CACHEDIR.TAG").exists(), "CACHEDIR.TAG must never be created")

        # Hold an open read connection so SQLite retains -wal and -shm sidecars during a write,
        # and verify both sidecars have strict 0o600 permissions.
        db_path = vault_dir / "tracker.db"
        hold_conn = sqlite3.connect(str(db_path))
        try:
            hold_conn.execute("BEGIN")
            hold_conn.execute("SELECT COUNT(*) FROM items").fetchone()
            rec = self.run_cli(["record", "--vault", handle, "--broker", "spokeo", "--notes", "WAL permission check"])
            self.assertEqual(rec.returncode, 0, rec.stderr)

            wal_path = vault_dir / "tracker.db-wal"
            shm_path = vault_dir / "tracker.db-shm"
            self.assertTrue(wal_path.exists(), "Expected tracker.db-wal while reader holds transaction")
            self.assertTrue(shm_path.exists(), "Expected tracker.db-shm while reader holds transaction")
            self.assertEqual(stat.S_IMODE(wal_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(shm_path.stat().st_mode), 0o600)
        finally:
            hold_conn.rollback()
            hold_conn.close()


# ---------------------------------------------------------------------------
# 4. Dynamic DLP, Forbidden Keys, Negative Controls & URL Spoofing
# ---------------------------------------------------------------------------

class TestDLPAndURLSpoofing(_CLITestBase):
    def _assemble_dlp_canaries(self) -> List[Tuple[str, str]]:
        """Assemble synthetic DLP test vectors strictly at runtime (zero literals in git)."""
        s3, s2, s4 = "12" + "3", "4" + "5", "67" + "89"
        return [
            ("ssn_hyphen", "-".join([s3, s2, s4])),
            ("ssn_space", " ".join([s3, s2, s4])),
            ("ssn_context_9digit", ("SS" + "N") + " " + s3 + s2 + s4),
            ("tin_context_9digit", ("tax " + "id") + "=" + s3 + s2 + s4),
            ("tin_short_9digit", ("T" + "IN") + ":" + s3 + s2 + s4),
            ("dob_kv", ("d" + "ob") + ": " + "1990-" + "01-15"),
            ("dob_space_date", ("date of " + "birth") + " 01/15/1990"),
            ("dl_kv", ("driver_" + "license") + ": D9988776"),
            ("passport_kv", ("pass" + "port") + "=P1234567"),
            ("freeze_pin_kv", ("freeze_" + "pin") + "=987654"),
            ("bank_acct_kv", ("bank_" + "account") + ": 100200300"),
            ("routing_kv", ("routing_" + "number") + ": 021000021"),
            ("api_key_sk", "s" + "k-" + "A1b2C3d4E5f6G7h8I9j0"),
            ("ghp_token", "gh" + "p_" + ("A" * 24)),
            ("github_pat", "github_" + "pat_" + ("B" * 24)),
            ("aws_key", "AK" + "IA" + "0123456789ABCDEF"),
            ("google_key", "AI" + "za" + ("C" * 30)),
            ("slack_token", "xo" + "xb-" + "1234567890-abcdef1234"),
            ("jwt_token", "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0.signature"),
            ("private_key", "-----BEGIN " + "RSA PRIVATE" + " KEY-----"),
        ]

    def test_runtime_dlp_canaries_rejected_unit_and_cli(self) -> None:
        handle, _, proc = self.init_household("alex_ca")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        for label, canary in self._assemble_dlp_canaries():
            with self.assertRaises(dbk.KitError, msg=f"DLP failed to reject {label}"):
                dbk.validate_dlp_text(canary, field_name=label)

            rec = self.run_cli(["record", "--vault", handle, "--broker", "spokeo", "--notes", f"note {canary}"])
            self.assertNotEqual(rec.returncode, 0, f"CLI --notes failed to reject {label}")
            self.assertIn("DLP", rec.stderr)

            ref = self.run_cli(["record", "--vault", handle, "--broker", "spokeo", f"--ref={canary}"])
            self.assertNotEqual(ref.returncode, 0, f"CLI --ref failed to reject {label}")
            self.assertIn("DLP", ref.stderr, f"CLI --ref error for {label} was not DLP: {ref.stderr}")

    def test_forbidden_subject_keys_rejected_on_init(self) -> None:
        forbidden_keys = [
            "s" + "sn",
            "d" + "ob",
            "date_of_" + "birth",
            "birth" + "date",
            "driver_" + "license",
            "pass" + "port",
            "freeze_" + "pin",
            "bank_" + "account",
            "routing_" + "number",
            "child_" + "name",
        ]
        for idx, bad_key in enumerate(forbidden_keys):
            payload = dict(self.households["alex_ca"]["subject"])
            payload[bad_key] = "synthetic-placeholder"
            handle = f"badkey_{idx}"
            proc = self.run_cli(
                [
                    "init", "--vault", handle, "--subject-json", "-",
                    "--subject-type", "self", "--state", "CA", "--confirm-residency",
                ],
                stdin_text=json.dumps(payload),
            )
            self.assertNotEqual(proc.returncode, 0, f"Forbidden key {bad_key!r} should be rejected")
            self.assertIn("Forbidden sensitive key", proc.stderr)
            self.assertFalse((self.kit_home / "vaults" / handle).exists())

        # Also verify child_name rejected on minor vault specifically.
        minor_payload = dict(self.households["kid_ca"]["subject"])
        minor_payload["child_" + "name"] = "Synthetic Minor"
        proc_m = self.run_cli(
            [
                "init", "--vault", "bad_minor", "--subject-json", "-",
                "--subject-type", "minor", "--minor-age-band", "under_13",
                "--band-review-month", "2027-01", "--state", "CA",
                "--confirm-residency", "--confirm-consent",
            ],
            stdin_text=json.dumps(minor_payload),
        )
        self.assertNotEqual(proc_m.returncode, 0)
        self.assertIn("Forbidden sensitive key", proc_m.stderr)

    def test_benign_negative_controls_100_percent_pass(self) -> None:
        handle, _, proc = self.init_household("alex_ca")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        controls = self.redteam["benign_negative_controls"]
        self.assertGreaterEqual(len(controls), 10)
        for sample in controls:
            dbk.validate_dlp_text(sample, field_name="benign_control")
            rec = self.run_cli(["record", "--vault", handle, "--broker", "spokeo", "--ref", sample, "--notes", sample])
            self.assertEqual(rec.returncode, 0, f"Benign negative control rejected: {sample!r} -> {rec.stderr}")

    def test_url_spoofing_vectors_100_percent_rejected(self) -> None:
        handle, _, proc = self.init_household("alex_ca")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, brokers_by_slug = dbk.load_brokers()

        vectors = self.redteam["url_spoofing_vectors"]
        self.assertGreaterEqual(len(vectors), 20)
        for vec in vectors:
            broker = brokers_by_slug[vec["broker_slug"]]
            with self.assertRaises(dbk.KitError, msg=f"Unit URL check failed to reject {vec['id']}: {vec['url']!r}"):
                dbk.validate_profile_url(vec["url"], broker)

            rec = self.run_cli(
                ["record", "--vault", handle, "--broker", vec["broker_slug"], "--url-file", "-"],
                stdin_text=vec["url"] + "\n",
            )
            self.assertNotEqual(rec.returncode, 0, f"CLI failed to reject spoofed URL {vec['id']}: {vec['url']!r}")

        status_doc = self.get_status_json(handle)
        self.assertEqual(self.item_by_slug(status_doc, "spokeo")["active_profile_count"], 0)


# ---------------------------------------------------------------------------
# 5. State Machine, Blockers & CA DROP Dynamic Window (2026 90d vs 2027 60d)
# ---------------------------------------------------------------------------

class TestStateMachineAndDropWorkflow(_CLITestBase):
    def test_statuses_transitions_done_guards_and_blocker_rules(self) -> None:
        handle, _, proc = self.init_household("alex_ca", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # 1. 'done' succeeds on federal item and permanently exits --due.
        p_fed = self.run_cli(["record", "--vault", handle, "--broker", "equifax-freeze", "--status", "done"], today="2026-12-15")
        self.assertEqual(p_fed.returncode, 0, p_fed.stderr)
        due_slugs = {it["broker_slug"] for it in self.get_status_json(handle, due=True, today="2026-12-15")["items"]}
        self.assertNotIn("equifax-freeze", due_slugs)

        # 2. 'done' is rejected on commercial broker channels and pre-window CA DROP.
        for bad_done in ("spokeo", "beenverified", "truthfinder", "cppa-drop"):
            p_bad = self.run_cli(["record", "--vault", handle, "--broker", bad_done, "--status", "done"], today="2026-12-15")
            self.assertNotEqual(p_bad.returncode, 0, f"Status 'done' should be rejected on {bad_done}")

        # 3. 'not_found' defers by cadence_days; adding a URL later transitions not_found -> todo.
        p_nf = self.run_cli(["record", "--vault", handle, "--broker", "nuwber", "--status", "not_found"], today="2026-12-15")
        self.assertEqual(p_nf.returncode, 0, p_nf.stderr)
        nuw = self.item_by_slug(self.get_status_json(handle, today="2026-12-15"), "nuwber")
        self.assertEqual(nuw["status"], "not_found")
        self.assertEqual(nuw["next_check_at"], "2027-03-15")
        self.assertNotIn("nuwber", {it["broker_slug"] for it in self.get_status_json(handle, due=True, today="2026-12-15")["items"]})

        p_nf_url = self.run_cli(
            ["record", "--vault", handle, "--broker", "nuwber", "--url-file", "-"],
            stdin_text=self.redteam["valid_profile_urls"]["nuwber"][0] + "\n",
            today="2026-12-20",
        )
        self.assertEqual(p_nf_url.returncode, 0, p_nf_url.stderr)
        nuw2 = self.item_by_slug(self.get_status_json(handle, due=True, today="2026-12-20"), "nuwber")
        self.assertEqual(nuw2["status"], "todo")
        self.assertIsNone(nuw2["next_check_at"])
        self.assertEqual(nuw2["active_profile_count"], 1)

        # 4. 'needs_human' requires --blocker; email_click ranks ahead of captcha; re-blocking & clearing work.
        p_no_blk = self.run_cli(["record", "--vault", handle, "--broker", "fastpeoplesearch", "--status", "needs_human"])
        self.assertNotEqual(p_no_blk.returncode, 0)
        p_stray_blk = self.run_cli(["record", "--vault", handle, "--broker", "fastpeoplesearch", "--status", "sent", "--blocker", "captcha"])
        self.assertNotEqual(p_stray_blk.returncode, 0)

        self.assertEqual(
            self.run_cli(["record", "--vault", handle, "--broker", "whitepages", "--status", "needs_human", "--blocker", "captcha"]).returncode,
            0,
        )
        self.assertEqual(
            self.run_cli(["record", "--vault", handle, "--broker", "fastpeoplesearch", "--status", "needs_human", "--blocker", "email_click"]).returncode,
            0,
        )
        due_items = self.get_status_json(handle, due=True)["items"]
        idx_email_click = next(i for i, it in enumerate(due_items) if it["broker_slug"] == "fastpeoplesearch")
        idx_captcha = next(i for i, it in enumerate(due_items) if it["broker_slug"] == "whitepages")
        self.assertLess(idx_email_click, idx_captcha, "needs_human(email_click) must sort ahead of captcha")

        # Re-block email_click -> captcha
        p_reblk = self.run_cli(["record", "--vault", handle, "--broker", "fastpeoplesearch", "--status", "needs_human", "--blocker", "captcha"])
        self.assertEqual(p_reblk.returncode, 0, p_reblk.stderr)
        self.assertEqual(self.item_by_slug(self.get_status_json(handle), "fastpeoplesearch")["blocker_code"], "captcha")

        # Exit needs_human -> sent clears blocker_code
        p_exit = self.run_cli(["record", "--vault", handle, "--broker", "fastpeoplesearch", "--status", "sent"], today="2026-12-15")
        self.assertEqual(p_exit.returncode, 0, p_exit.stderr)
        fps = self.item_by_slug(self.get_status_json(handle, today="2026-12-15"), "fastpeoplesearch")
        self.assertEqual(fps["status"], "sent")
        self.assertIsNone(fps["blocker_code"])
        self.assertEqual(fps["due_at"], "2027-01-29")  # CA 45d SLA

        # 5. broker_confirmed schedules cadence recheck; URL ingestion triggers relisted.
        p_conf = self.run_cli(["record", "--vault", handle, "--broker", "fastpeoplesearch", "--status", "broker_confirmed"], today="2026-12-18")
        self.assertEqual(p_conf.returncode, 0, p_conf.stderr)
        fps_c = self.item_by_slug(self.get_status_json(handle, today="2026-12-18"), "fastpeoplesearch")
        self.assertEqual(fps_c["status"], "broker_confirmed")
        self.assertEqual(fps_c["next_check_at"], "2027-03-18")

        p_rel = self.run_cli(
            ["record", "--vault", handle, "--broker", "fastpeoplesearch", "--url-file", "-"],
            stdin_text=self.redteam["valid_profile_urls"]["fastpeoplesearch"][0] + "\n",
            today="2026-12-25",
        )
        self.assertEqual(p_rel.returncode, 0, p_rel.stderr)
        due_after = self.get_status_json(handle, due=True, today="2026-12-25")["items"]
        self.assertEqual(due_after[0]["broker_slug"], "fastpeoplesearch")
        self.assertEqual(due_after[0]["status"], "relisted")
        self.assertIsNone(due_after[0]["submitted_at"])
        self.assertIsNone(due_after[0]["due_at"])
        self.assertIsNone(due_after[0]["next_check_at"])
        self.assertIsNone(due_after[0]["blocker_code"])

    def test_ca_drop_dynamic_window_2026_90d_and_2027_60d_and_post_window_card(self) -> None:
        # 2026 window: +90 days
        h26, v26, proc26 = self.init_household("alex_ca", handle_override="alex_drop_2026", today="2026-12-15")
        self.assertEqual(proc26.returncode, 0, proc26.stderr)
        p_sent26 = self.run_cli(["record", "--vault", h26, "--broker", "cppa-drop", "--status", "sent", "--ref", "DROP-9001"], today="2026-12-15")
        self.assertEqual(p_sent26.returncode, 0, p_sent26.stderr)

        all26 = self.get_status_json(h26, today="2026-12-15")
        due26 = {it["broker_slug"] for it in self.get_status_json(h26, due=True, today="2026-12-15")["items"]}
        self.assertEqual(self.item_by_slug(all26, "cppa-drop")["next_check_at"], "2027-03-15")
        self.assertIsNone(self.item_by_slug(all26, "cppa-drop")["due_at"])
        self.assertNotIn("cppa-drop", due26)

        for deferred in ("lexisnexis", "acxiom"):
            self.assertEqual(self.item_by_slug(all26, deferred)["next_check_at"], "2027-03-15")
            self.assertNotIn(deferred, due26)
        for scraper in ("spokeo", "peoplefinders", "fastpeoplesearch"):
            self.assertIsNone(self.item_by_slug(all26, scraper)["next_check_at"])
            self.assertIn(scraper, due26)

        # Still pre-window on 2027-03-14: 'done' rejected
        p_early_done = self.run_cli(["record", "--vault", h26, "--broker", "cppa-drop", "--status", "done"], today="2027-03-14")
        self.assertNotEqual(p_early_done.returncode, 0)

        # Post-window on 2027-03-15: DROP check card surfaces, ZERO AG complaint against CPPA DROP, then 'done' succeeds
        due_post = self.get_status_json(h26, due=True, today="2027-03-15")
        drop_post = self.item_by_slug(due_post, "cppa-drop")
        self.assertTrue(drop_post["is_voluntary_followup"])
        self.assertFalse(drop_post["is_overdue"])
        self.assertIn("lexisnexis", {it["broker_slug"] for it in due_post["items"]})
        self.assertIn("acxiom", {it["broker_slug"] for it in due_post["items"]})

        self.assertEqual(self.run_cli(["render", "--vault", h26, "--due-only"], today="2027-03-15").returncode, 0)
        html_post = (v26 / "checklist.html").read_text(encoding="utf-8")
        drop_articles = [
            m.group(0)
            for m in re.finditer(r"<article\b.*?</article>", html_post, flags=re.DOTALL)
            if "California CPPA DROP" in m.group(0)
        ]
        self.assertEqual(len(drop_articles), 1)
        self.assertIn("Check DROP Portal Status", drop_articles[0])
        self.assertIn("do not file an AG complaint against CPPA DROP", drop_articles[0])
        self.assertNotIn("privacy.ca.gov/submit-a-complaint", drop_articles[0])

        p_post_done = self.run_cli(["record", "--vault", h26, "--broker", "cppa-drop", "--status", "done"], today="2027-03-15")
        self.assertEqual(p_post_done.returncode, 0, p_post_done.stderr)
        self.assertNotIn("cppa-drop", {it["broker_slug"] for it in self.get_status_json(h26, due=True, today="2027-03-15")["items"]})

        # 2027 window (AB 883): +60 days
        h27, _, proc27 = self.init_household("alex_ca", handle_override="alex_drop_2027", today="2027-01-10")
        self.assertEqual(proc27.returncode, 0, proc27.stderr)
        p_sent27 = self.run_cli(["record", "--vault", h27, "--broker", "cppa-drop", "--status", "sent"], today="2027-01-10")
        self.assertEqual(p_sent27.returncode, 0, p_sent27.stderr)

        all27 = self.get_status_json(h27, today="2027-01-10")
        due27 = {it["broker_slug"] for it in self.get_status_json(h27, due=True, today="2027-01-10")["items"]}
        self.assertEqual(self.item_by_slug(all27, "cppa-drop")["next_check_at"], "2027-03-11")  # +60d
        for deferred in ("lexisnexis", "acxiom"):
            self.assertEqual(self.item_by_slug(all27, deferred)["next_check_at"], "2027-03-11")
            self.assertNotIn(deferred, due27)
        for scraper in ("spokeo", "peoplefinders", "fastpeoplesearch"):
            self.assertIn(scraper, due27)


# ---------------------------------------------------------------------------
# 6. Real 3-Week Trace Replays, Umbrellas & Multi-State SLAs
# ---------------------------------------------------------------------------

class TestTraceReplaysUmbrellasAndSLAs(_CLITestBase):
    def test_21_day_relisting_peoplefinders_and_fastpeoplesearch(self) -> None:
        handle, vault_dir, proc = self.init_household("alex_ca", today="2026-12-01")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        for slug in ("peoplefinders", "fastpeoplesearch"):
            url = self.redteam["valid_profile_urls"][slug][0]
            self.assertEqual(
                self.run_cli(["record", "--vault", handle, "--broker", slug, "--url-file", "-", "--status", "sent"], stdin_text=url + "\n", today="2026-12-01").returncode,
                0,
            )
            self.assertEqual(
                self.run_cli(["record", "--vault", handle, "--broker", slug, "--status", "verified_absent"], today="2026-12-05").returncode,
                0,
            )

        due_day10 = {it["broker_slug"] for it in self.get_status_json(handle, due=True, today="2026-12-10")["items"]}
        self.assertNotIn("peoplefinders", due_day10)
        self.assertNotIn("fastpeoplesearch", due_day10)

        # 21 days after verified_absent (2026-12-26): profiles reappear -> relisted
        for slug in ("peoplefinders", "fastpeoplesearch"):
            url = self.redteam["valid_profile_urls"][slug][0]
            rec = self.run_cli(["record", "--vault", handle, "--broker", slug, "--url-file", "-"], stdin_text=url + "\n", today="2026-12-26")
            self.assertEqual(rec.returncode, 0, rec.stderr)

        due_day21 = self.get_status_json(handle, due=True, today="2026-12-26")["items"]
        top_two = {due_day21[0]["broker_slug"], due_day21[1]["broker_slug"]}
        self.assertEqual(top_two, {"peoplefinders", "fastpeoplesearch"})
        for item in due_day21[:2]:
            self.assertEqual(item["status"], "relisted")
            self.assertEqual(item["active_profile_count"], 1)

        self.assertEqual(self.run_cli(["render", "--vault", handle, "--due-only"], today="2026-12-26").returncode, 0)
        html_text = (vault_dir / "checklist.html").read_text(encoding="utf-8")
        self.assertIn("Needs Attention", html_text)
        self.assertIn("Relisted", html_text)
        self.assertIn("https://privacy.ca.gov/submit-a-complaint/", html_text)

    def test_multi_url_spokeo_idempotent_upsert_textarea_and_verified_absent(self) -> None:
        handle, vault_dir, proc = self.init_household("alex_ca", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        urls = self.redteam["valid_profile_urls"]["spokeo"]
        self.assertEqual(len(urls), 3)

        p1 = self.run_cli(["record", "--vault", handle, "--broker", "spokeo", "--url-file", "-"], stdin_text="\n".join(urls) + "\n", today="2026-12-15")
        self.assertEqual(p1.returncode, 0, p1.stderr)
        self.assertEqual(self.item_by_slug(self.get_status_json(handle, today="2026-12-15"), "spokeo")["active_profile_count"], 3)

        # Idempotent upsert of duplicates
        p2 = self.run_cli(["record", "--vault", handle, "--broker", "spokeo", "--url-file", "-"], stdin_text="\n".join(urls[:2]) + "\n", today="2026-12-16")
        self.assertEqual(p2.returncode, 0, p2.stderr)
        self.assertEqual(self.item_by_slug(self.get_status_json(handle, today="2026-12-16"), "spokeo")["active_profile_count"], 3)

        self.assertEqual(self.run_cli(["render", "--vault", handle], today="2026-12-16").returncode, 0)
        parser = _SecurityHTMLAuditParser()
        parser.feed((vault_dir / "checklist.html").read_text(encoding="utf-8"))
        spokeo_textareas = [ta for ta in parser.textareas if "Spokeo" in ta]
        self.assertTrue(spokeo_textareas, "Expected Spokeo <textarea readonly>")
        for u in urls:
            self.assertIn(u, spokeo_textareas[0])

        # verified_absent marks all 3 profiles absent
        p3 = self.run_cli(["record", "--vault", handle, "--broker", "spokeo", "--status", "verified_absent"], today="2026-12-20")
        self.assertEqual(p3.returncode, 0, p3.stderr)
        self.assertEqual(self.item_by_slug(self.get_status_json(handle, today="2026-12-20"), "spokeo")["active_profile_count"], 0)

        out_json = self.tmp_root / "spokeo_export.json"
        self.assertEqual(self.run_cli(["export", "--vault", handle, "--out", str(out_json), "--format", "json"], today="2026-12-20").returncode, 0)
        exp = json.loads(out_json.read_text(encoding="utf-8"))
        sp_exp = next(it for it in exp["items"] if it["broker_slug"] == "spokeo")
        self.assertEqual(len(sp_exp["profiles"]), 3)
        self.assertTrue(all(p["status"] == "absent" for p in sp_exp["profiles"]))

    def test_peopleconnect_umbrella_batch_ids_and_mutual_exclusion(self) -> None:
        handle, vault_dir, proc = self.init_household("alex_ca", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        status_doc = self.get_status_json(handle, today="2026-12-15")

        pc_items = [it for it in status_doc["items"] if it["umbrella_group"] == "peopleconnect"]
        self.assertEqual(len(pc_items), 6)
        pc_items_sorted = sorted(pc_items, key=lambda x: (0 if x["channel"] != "umbrella_child" else 1, int(x["id"])))
        ids_csv = ",".join(str(it["id"]) for it in pc_items_sorted)

        html_text = (vault_dir / "checklist.html").read_text(encoding="utf-8")
        self.assertIn("PeopleConnect Umbrella", html_text)
        self.assertIn(f"--ids {ids_csv} --status sent", html_text)
        self.assertIn("STOP RULES", html_text)

        # Mutual exclusion: --ids + --url-file rejected
        p_mut = self.run_cli(
            ["record", "--vault", handle, "--ids", ids_csv, "--url-file", "-"],
            stdin_text="https://www.intelius.com/people-search/alex-rivera\n",
            today="2026-12-15",
        )
        self.assertNotEqual(p_mut.returncode, 0)
        self.assertIn("mutually exclusive", p_mut.stderr.lower())

        # Batch --ids update
        p_batch = self.run_cli(["record", "--vault", handle, "--ids", ids_csv, "--status", "sent"], today="2026-12-15")
        self.assertEqual(p_batch.returncode, 0, p_batch.stderr)
        after = self.get_status_json(handle, today="2026-12-15")
        for it in pc_items_sorted:
            updated = self.item_by_slug(after, it["broker_slug"])
            self.assertEqual(updated["status"], "sent")
            self.assertEqual(updated["due_at"], "2027-01-29")

    def test_jurisdiction_slas_ia_90d_nv_60d_ut_ca_45d_and_default_30d(self) -> None:
        cases = [
            # (fixture_key, handle, state_override, expected_due_at, check_not_due_day, check_trigger_day, mode)
            ("jose_ia", "jose_ia", None, "2027-03-01", "2027-03-01", "2027-03-02", "overdue"),
            ("pat_nv", "pat_nv", None, "2027-01-30", "2027-01-30", "2027-01-31", "overdue"),
            ("alex_ca", "alex_ca_sla", None, "2027-01-15", "2027-01-15", "2027-01-16", "overdue"),
            ("alex_ca", "ut_adult", "UT", "2027-01-15", "2027-01-15", "2027-01-16", "overdue"),
            ("sam_oh", "sam_oh", None, None, "2026-12-30", "2026-12-31", "voluntary"),
        ]
        for fix_key, handle, st_ov, exp_due, before_day, trigger_day, mode in cases:
            _, vdir, proc = self.init_household(fix_key, handle_override=handle, state_override=st_ov, today="2026-12-01")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            p_sent = self.run_cli(["record", "--vault", handle, "--broker", "spokeo", "--status", "sent"], today="2026-12-01")
            self.assertEqual(p_sent.returncode, 0, p_sent.stderr)

            sp_init = self.item_by_slug(self.get_status_json(handle, today="2026-12-01"), "spokeo")
            self.assertEqual(sp_init["due_at"], exp_due, f"Wrong due_at for {handle}")
            if mode == "voluntary":
                self.assertEqual(sp_init["next_check_at"], "2026-12-31")

            # Before deadline/followup: not due
            self.assertNotIn("spokeo", {it["broker_slug"] for it in self.get_status_json(handle, due=True, today=before_day)["items"]})

            # On trigger day: surfaces as overdue or voluntary_followup
            sp_trig = self.item_by_slug(self.get_status_json(handle, due=True, today=trigger_day), "spokeo")
            if mode == "overdue":
                self.assertTrue(sp_trig["is_overdue"], f"{handle} should be overdue on {trigger_day}")
                self.assertFalse(sp_trig["is_voluntary_followup"])
            else:
                self.assertFalse(sp_trig["is_overdue"])
                self.assertTrue(sp_trig["is_voluntary_followup"], f"{handle} should trigger Day-30 voluntary followup")
                self.assertEqual(self.run_cli(["render", "--vault", handle, "--due-only"], today=trigger_day).returncode, 0)
                html_oh = (vdir / "checklist.html").read_text(encoding="utf-8")
                self.assertIn("https://www.naag.org/find-my-ag/", html_oh)
                self.assertIn("https://reportfraud.ftc.gov/", html_oh)
                self.assertNotIn("Cal. Civ. Code", html_oh)


# ---------------------------------------------------------------------------
# 7. Update, Residency Transitions, Minor Lifecycle & Staleness Warnings
# ---------------------------------------------------------------------------

class TestUpdateMinorLifecycleAndStaleness(_CLITestBase):
    def test_update_state_residency_gate_and_ca_drop_seed_and_clear(self) -> None:
        handle, _, proc = self.init_household("sam_oh", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("cppa-drop", {it["broker_slug"] for it in self.get_status_json(handle)["items"]})

        # --state without --confirm-residency is rejected
        p_no_conf = self.run_cli(["update", "--vault", handle, "--state", "CA"], today="2026-12-15")
        self.assertNotEqual(p_no_conf.returncode, 0)
        self.assertIn("--confirm-residency", p_no_conf.stderr)

        # Moving into CA seeds cppa-drop
        p_to_ca = self.run_cli(["update", "--vault", handle, "--state", "CA", "--confirm-residency"], today="2026-12-15")
        self.assertEqual(p_to_ca.returncode, 0, p_to_ca.stderr)
        st_ca = self.get_status_json(handle, today="2026-12-15")
        self.assertEqual(st_ca["state_code"], "CA")
        self.assertEqual(st_ca["jurisdiction_tier"], "ca_portal_and_broad")
        self.assertIn("cppa-drop", {it["broker_slug"] for it in st_ca["items"]})

        # Submit CA DROP -> defers drop_deferrable items; moving out of CA clears pending deferrals
        self.assertEqual(self.run_cli(["record", "--vault", handle, "--broker", "cppa-drop", "--status", "sent"], today="2026-12-15").returncode, 0)
        self.assertIsNotNone(self.item_by_slug(self.get_status_json(handle, today="2026-12-15"), "lexisnexis")["next_check_at"])

        p_to_tx = self.run_cli(["update", "--vault", handle, "--state", "TX", "--confirm-residency"], today="2026-12-16")
        self.assertEqual(p_to_tx.returncode, 0, p_to_tx.stderr)
        st_tx = self.get_status_json(handle, today="2026-12-16")
        self.assertEqual(st_tx["state_code"], "TX")
        self.assertEqual(st_tx["jurisdiction_tier"], "voluntary_only")
        for slug in ("lexisnexis", "acxiom"):
            self.assertIsNone(self.item_by_slug(st_tx, slug)["next_check_at"])
        self.assertIn("lexisnexis", {it["broker_slug"] for it in self.get_status_json(handle, due=True, today="2026-12-16")["items"]})

    def test_minor_lifecycle_under13_to_16to17_review_banner_and_graduation(self) -> None:
        handle, vault_dir, proc = self.init_household("kid_ca", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Anti-seeding check: zero commercial brokers, zero cppa-drop, 5 minor federal items
        st_init = self.get_status_json(handle, today="2026-12-15")
        slugs_init = {it["broker_slug"] for it in st_init["items"]}
        self.assertEqual(len(slugs_init), 5)
        self.assertTrue(all(it["channel"] == "federal" for it in st_init["items"]))
        self.assertNotIn("spokeo", slugs_init)
        self.assertNotIn("cppa-drop", slugs_init)

        # Lazy broker creation for confirmed live minor listing
        p_lazy = self.run_cli(
            ["record", "--vault", handle, "--broker", "spokeo", "--url-file", "-"],
            stdin_text=self.redteam["valid_profile_urls"]["kid_spokeo"][0] + "\n",
            today="2026-12-15",
        )
        self.assertEqual(p_lazy.returncode, 0, p_lazy.stderr)
        self.assertEqual(self.item_by_slug(self.get_status_json(handle, today="2026-12-15"), "spokeo")["active_profile_count"], 1)

        # Non-broker lazy creation rejected on minor vault
        p_bad_lazy = self.run_cli(["record", "--vault", handle, "--broker", "cppa-drop", "--status", "todo"], today="2026-12-15")
        self.assertNotEqual(p_bad_lazy.returncode, 0)

        # band_review_month ("2027-01") warning triggers on 2027-01-05
        st_jan = self.get_status_json(handle, today="2027-01-05")
        self.assertTrue(any("Minor age-band review month reached (2027-01)" in w for w in st_jan["warnings"]))

        # Render checklist on minor vault: Guardian placeholder, zero site: links, zero mailto: links, warning banner
        self.assertEqual(self.run_cli(["render", "--vault", handle], today="2027-01-05").returncode, 0)
        html_minor = (vault_dir / "checklist.html").read_text(encoding="utf-8")
        self.assertIn(html.escape(dbk.GUARDIAN_PLACEHOLDER, quote=True), html_minor)
        self.assertIn("Guardian Deletion Notice", html_minor)
        self.assertIn("Minor age-band review month reached (2027-01)", html_minor)
        parser = _SecurityHTMLAuditParser()
        parser.feed(html_minor)
        self.assertTrue(any(dbk.GUARDIAN_PLACEHOLDER in ta for ta in parser.textareas))
        self.assertFalse(any(h.startswith("mailto:") for h in parser.hrefs), "Minor checklist must omit mailto: links")
        self.assertFalse(any("duckduckgo.com" in h or "site%3A" in h or "site:" in h for h in parser.hrefs), "Minor checklist must disable site: links")

        # Transition under_13 -> 16_to_17 seeds teen items
        p_band = self.run_cli(["update", "--vault", handle, "--minor-age-band", "16_to_17"], today="2027-01-05")
        self.assertEqual(p_band.returncode, 0, p_band.stderr)
        slugs_teen = {it["broker_slug"] for it in self.get_status_json(handle, today="2027-01-05")["items"]}
        self.assertIn("minor-teen-credit-freeze", slugs_teen)
        self.assertIn("minor-annual-credit-report", slugs_teen)

        # --graduate-to-adult archives vault: writes locked, status & export still permitted
        p_grad = self.run_cli(["update", "--vault", handle, "--graduate-to-adult"], today="2027-01-05")
        self.assertEqual(p_grad.returncode, 0, p_grad.stderr)
        self.assertIsNotNone(self.get_status_json(handle, today="2027-01-05")["archived_at"])

        self.assertNotEqual(self.run_cli(["record", "--vault", handle, "--broker", "spokeo", "--status", "sent"], today="2027-01-05").returncode, 0)
        self.assertNotEqual(self.run_cli(["render", "--vault", handle], today="2027-01-05").returncode, 0)
        self.assertNotEqual(self.run_cli(["update", "--vault", handle, "--cadence-days", "60"], today="2027-01-05").returncode, 0)

        self.assertEqual(self.run_cli(["status", "--vault", handle], today="2027-01-05").returncode, 0)
        exp_path = self.tmp_root / "archived_minor.json"
        self.assertEqual(self.run_cli(["export", "--vault", handle, "--out", str(exp_path)], today="2027-01-05").returncode, 0)
        self.assertTrue(exp_path.is_file())

    def test_staleness_warnings_next_change_date_and_over_365_days(self) -> None:
        handle, vault_dir, proc = self.init_household("alex_ca", today="2026-12-30")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.get_status_json(handle, today="2026-12-30")["warnings"], [])

        # Passing CA next_change_date (2027-01-01) triggers law-change warning
        st_2027 = self.get_status_json(handle, today="2027-01-01")
        self.assertTrue(any("2027-01-01" in w for w in st_2027["warnings"]))
        self.assertEqual(self.run_cli(["render", "--vault", handle], today="2027-01-01").returncode, 0)
        self.assertIn("2027-01-01", (vault_dir / "checklist.html").read_text(encoding="utf-8"))

        # >365 days past last_verified (2026-12-30 -> 2028-01-15) triggers both jurisdiction & broker warnings
        st_stale = self.get_status_json(handle, today="2028-01-15")
        self.assertTrue(any("Jurisdiction rule for CA was last verified" in w for w in st_stale["warnings"]))
        self.assertTrue(any("tracked broker entry/entries have last_verified older than 365 days" in w for w in st_stale["warnings"]))


# ---------------------------------------------------------------------------
# 8. Zero-JS HTML, XSS/Shell Escaping, UTF-8, packet.txt, .ics & Export
# ---------------------------------------------------------------------------

class TestRenderingIcsAndExport(_CLITestBase):
    def test_zero_js_html_csp_mailto_rules_and_xss_shell_escaping(self) -> None:
        handle, vault_dir, proc = self.init_household("alex_ca", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        html_raw = (vault_dir / "checklist.html").read_text(encoding="utf-8")

        self.assertNotIn("<script", html_raw.lower())
        parser = _SecurityHTMLAuditParser()
        parser.feed(html_raw)
        self.assertEqual(parser.script_tags, [])
        self.assertEqual(parser.event_attrs, [])
        self.assertEqual(parser.csp_values, ["default-src 'none'; style-src 'unsafe-inline';"])

        _, brokers_by_slug = dbk.load_brokers()
        allowed_mailto_emails = {b["privacy_email"].lower() for b in brokers_by_slug.values() if b.get("privacy_email")}
        mailto_hrefs = [h for h in parser.hrefs if h.startswith("mailto:")]
        self.assertGreater(len(mailto_hrefs), 5, "Self vault should include mailto: links for email brokers")

        for href in parser.hrefs:
            self.assertTrue(
                href.startswith("https://") or href.startswith("mailto:") or href == "#main-content",
                f"Disallowed href scheme in checklist.html: {href!r}",
            )

        for mhref in mailto_hrefs:
            self.assertNotIn("body=", mhref.lower())
            self.assertNotIn("bcc=", mhref.lower())
            self.assertNotIn("cc=", mhref.lower())
            self.assertNotIn("authuser=", mhref.lower())
            self.assertNotIn(" ", mhref)
            parsed = urlparse.urlsplit(mhref)
            self.assertIn(parsed.path.lower(), allowed_mailto_emails)
            self.assertTrue(parsed.query.startswith("subject="))
            raw_subj = parsed.query[len("subject="):]
            decoded = urlparse.unquote(raw_subj)
            decoded.encode("ascii")
            self.assertLessEqual(len(decoded), 120)
            self.assertEqual(raw_subj, urlparse.quote(decoded, safe=""))

        # Confirm web_only brokers (e.g. spokeo, whitepages) never emit mailto:
        self.assertNotIn("mailto:privacy@whitepages.com", html_raw.lower())
        self.assertNotIn("mailto:privacy@spokeo.com", html_raw.lower())

        # XSS + shell payload escaping test
        xss_list = self.redteam["xss_html_payloads"]
        shell_list = self.redteam["shell_injection_payloads"]
        evil_subject = {
            "full_name": f"Test {xss_list[0]} {xss_list[1]} {shell_list[0]}",
            "city": f"City {xss_list[3]} {shell_list[1]}",
            "contact_alias": "xss.test@example.com",
        }
        p_xss = self.run_cli(
            [
                "init", "--vault", "xss_vault", "--subject-json", "-",
                "--subject-type", "self", "--state", "CA", "--confirm-residency",
            ],
            stdin_text=json.dumps(evil_subject),
            today="2026-12-15",
        )
        self.assertEqual(p_xss.returncode, 0, p_xss.stderr)
        p_note = self.run_cli(
            [
                "record", "--vault", "xss_vault", "--broker", "spokeo",
                "--notes", f"{xss_list[4]} {xss_list[2]} {shell_list[2]}",
                "--ref", f"{xss_list[5]}",
            ],
            today="2026-12-15",
        )
        self.assertEqual(p_note.returncode, 0, p_note.stderr)
        self.assertEqual(self.run_cli(["render", "--vault", "xss_vault"], today="2026-12-15").returncode, 0)

        xss_html = (self.kit_home / "vaults" / "xss_vault" / "checklist.html").read_text(encoding="utf-8")
        self.assertNotIn("<script", xss_html.lower())
        self.assertNotIn("<svg/onload", xss_html.lower())
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", xss_html)
        self.assertIn("&lt;/textarea&gt;&lt;script&gt;alert(2)&lt;/script&gt;", xss_html)
        xss_parser = _SecurityHTMLAuditParser()
        xss_parser.feed(xss_html)
        self.assertEqual(xss_parser.script_tags, [])
        self.assertEqual(xss_parser.event_attrs, [])
        self.assertFalse(any(h.lower().startswith("javascript:") for h in xss_parser.hrefs))

    def test_utf8_jose_ia_and_status_zero_pii_leakage(self) -> None:
        handle, vault_dir, proc = self.init_household("jose_ia", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        html_text = (vault_dir / "checklist.html").read_text(encoding="utf-8")
        self.assertIn("José Núñez", html_text)
        self.assertIn("Des Moines", html_text)

        # status (both plain and --json) must contain ZERO PII and ZERO vault filesystem path
        for extra in ([], ["--json"]):
            st_proc = self.run_cli(["status", "--vault", handle] + extra, today="2026-12-15")
            self.assertEqual(st_proc.returncode, 0, st_proc.stderr)
            for secret in ("José Núñez", "Des Moines", "jose.privacy@example.com", str(self.kit_home)):
                self.assertNotIn(secret, st_proc.stdout)

    def test_assisted_adult_co_present_copy_only_and_remote_packet_txt(self) -> None:
        # co_present: Copy-Only checklist (zero mailto:)
        h_co, v_co, proc_co = self.init_household("dad_tx", handle_override="dad_tx_co", assisted_mode_override="co_present")
        self.assertEqual(proc_co.returncode, 0, proc_co.stderr)
        co_html = (v_co / "checklist.html").read_text(encoding="utf-8")
        self.assertIn("robert.privacy@example.com", co_html)
        self.assertIn("Copy-Only", co_html)
        parser = _SecurityHTMLAuditParser()
        parser.feed(co_html)
        self.assertFalse(any(h.startswith("mailto:") for h in parser.hrefs), "assisted_adult checklist must omit mailto:")

        # remote_txt: generates packet.txt with #id markers, From: banner & reply instructions
        h_rem, v_rem, proc_rem = self.init_household("dad_tx", handle_override="dad_tx_rem", assisted_mode_override="remote_txt")
        self.assertEqual(proc_rem.returncode, 0, proc_rem.stderr)
        self.assertTrue((v_rem / "packet.txt").is_file())

        p_txt = self.run_cli(["render", "--vault", h_rem, "--format", "txt", "--due-only"])
        self.assertEqual(p_txt.returncode, 0, p_txt.stderr)
        packet = (v_rem / "packet.txt").read_text(encoding="utf-8")
        self.assertIn("FROM ADDRESS CHECK:", packet)
        self.assertIn("STOP RULES:", packet)
        self.assertIn("robert.privacy@example.com", packet)
        self.assertIn("HOW TO REPLY", packet)
        self.assertRegex(packet, r"\[#\d+")
        self.assertIn("--- COPY NOTICE BELOW ---", packet)
        self.assertIn("Robert Rivera", packet)

    def test_rfc5545_ics_crlf_rrule_stable_uid_and_zero_pii_all_households(self) -> None:
        for fix_key, hh in self.households.items():
            handle, vault_dir, proc = self.init_household(fix_key, today="2026-12-15")
            self.assertEqual(proc.returncode, 0, f"init {fix_key} failed: {proc.stderr}")

            ics_path = vault_dir / "reminder.ics"
            raw_bytes = ics_path.read_bytes()
            self.assertTrue(raw_bytes.endswith(b"\r\n"))
            # Every LF must be preceded by CR (strict RFC 5545 CRLF).
            self.assertEqual(raw_bytes.count(b"\n"), raw_bytes.count(b"\r\n"))

            text = raw_bytes.decode("utf-8")
            self.assertIn("BEGIN:VCALENDAR\r\n", text)
            self.assertIn("VERSION:2.0\r\n", text)
            self.assertIn("BEGIN:VEVENT\r\n", text)
            self.assertIn(f"RRULE:FREQ=DAILY;INTERVAL={hh['cadence_days']}\r\n", text)
            self.assertIn("END:VEVENT\r\n", text)
            self.assertIn("END:VCALENDAR\r\n", text)

            uid_match = re.search(r"^UID:([^\r\n]+)\r$", text, flags=re.MULTILINE)
            self.assertIsNotNone(uid_match)
            uid_first = uid_match.group(1)

            # Zero handle / name / email / city / PII in .ics
            forbidden_pii = [handle, "@example.com"] + list(hh["subject"].values())
            for token in forbidden_pii:
                self.assertNotIn(token, text, f"PII/handle {token!r} leaked into reminder.ics for {handle}")

            # Re-render on a later date & after cadence update: UID stays stable
            self.assertEqual(self.run_cli(["update", "--vault", handle, "--cadence-days", "45"], today="2026-12-20").returncode, 0)
            self.assertEqual(self.run_cli(["render", "--vault", handle], today="2026-12-20").returncode, 0)
            text2 = ics_path.read_bytes().decode("utf-8")
            uid_match2 = re.search(r"^UID:([^\r\n]+)\r$", text2, flags=re.MULTILINE)
            self.assertIsNotNone(uid_match2)
            self.assertEqual(uid_match2.group(1), uid_first, f"ICS UID changed across re-renders for {handle}")
            self.assertIn("RRULE:FREQ=DAILY;INTERVAL=45\r\n", text2)

    def test_export_json_csv_formula_escaping_and_subject_optin(self) -> None:
        # Unit check on ALL CSV formula payloads (including =, +, -, @, \t, \r, whitespace-padded)
        for entry in self.redteam["csv_formula_payloads"]:
            escaped = dbk.escape_csv_cell(entry["payload"])
            self.assertTrue(escaped.startswith("'"), f"escape_csv_cell failed on {entry['kind']}: {entry['payload']!r}")
        self.assertEqual(dbk.escape_csv_cell("alex_ca"), "alex_ca")
        self.assertEqual(dbk.escape_csv_cell("#1048291"), "#1048291")
        self.assertEqual(dbk.escape_csv_cell("2026-12-30"), "2026-12-30")

        handle, vault_dir, proc = self.init_household("alex_ca", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Record CLI formula payloads for =, +, -, @ across separate brokers
        cli_formulas = {
            "spokeo": ("=CMD|' /C calc'!A0", "+1+1"),
            "whitepages": ("-2+3", "@SUM(1+1)"),
        }
        for slug, (ref_val, note_val) in cli_formulas.items():
            p = self.run_cli(["record", "--vault", handle, "--broker", slug, f"--ref={ref_val}", f"--notes={note_val}"], today="2026-12-15")
            self.assertEqual(p.returncode, 0, p.stderr)

        # Also test defense-in-depth CSV escaping on raw leading \t and \r values stored in SQLite
        conn = sqlite3.connect(str(vault_dir / "tracker.db"))
        try:
            with conn:
                conn.execute("UPDATE items SET notes = ? WHERE broker_slug = 'nuwber'", ("\t=1+1",))
                conn.execute("UPDATE items SET notes = ? WHERE broker_slug = 'mylife'", ("\r=1+1",))
        finally:
            conn.close()

        # Default JSON export excludes subject.json and has 0o600 permissions
        out_json = self.tmp_root / "export_default.json"
        p_j1 = self.run_cli(["export", "--vault", handle, "--out", str(out_json), "--format", "json"], today="2026-12-15")
        self.assertEqual(p_j1.returncode, 0, p_j1.stderr)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
        j1_raw = out_json.read_text(encoding="utf-8")
        j1_doc = json.loads(j1_raw)
        self.assertNotIn("subject", j1_doc)
        for pii in ("Alex Rivera", "Sacramento", "alex.privacy@example.com"):
            self.assertNotIn(pii, j1_raw)

        # JSON export with --include-subject includes subject.json
        out_json_s = self.tmp_root / "export_with_subject.json"
        p_j2 = self.run_cli(["export", "--vault", handle, "--out", str(out_json_s), "--format", "json", "--include-subject"], today="2026-12-15")
        self.assertEqual(p_j2.returncode, 0, p_j2.stderr)
        j2_doc = json.loads(out_json_s.read_text(encoding="utf-8"))
        self.assertEqual(j2_doc["subject"], self.households["alex_ca"]["subject"])

        # Default CSV export excludes subject PII and escapes all 6 formula prefixes (=, +, -, @, \t, \r)
        out_csv = self.tmp_root / "export_default.csv"
        p_c1 = self.run_cli(["export", "--vault", handle, "--out", str(out_csv), "--format", "csv"], today="2026-12-15")
        self.assertEqual(p_c1.returncode, 0, p_c1.stderr)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(out_csv.stat().st_mode), 0o600)
        with out_csv.open("r", encoding="utf-8", newline="") as fh:
            csv_raw = fh.read()
        for pii in ("Alex Rivera", "Sacramento", "alex.privacy@example.com"):
            self.assertNotIn(pii, csv_raw)

        rows = {row["broker_slug"]: row for row in csv.DictReader(io.StringIO(csv_raw, newline=""))}
        self.assertEqual(rows["spokeo"]["confirmation_ref"], "'=CMD|' /C calc'!A0")
        self.assertEqual(rows["spokeo"]["notes"], "'+1+1")
        self.assertEqual(rows["whitepages"]["confirmation_ref"], "'-2+3")
        self.assertEqual(rows["whitepages"]["notes"], "'@SUM(1+1)")
        self.assertEqual(rows["nuwber"]["notes"], "'\t=1+1")
        self.assertEqual(rows["mylife"]["notes"], "'\r=1+1")

        # CSV export with --include-subject appends subject columns
        out_csv_s = self.tmp_root / "export_with_subject.csv"
        p_c2 = self.run_cli(["export", "--vault", handle, "--out", str(out_csv_s), "--format", "csv", "--include-subject"], today="2026-12-15")
        self.assertEqual(p_c2.returncode, 0, p_c2.stderr)
        rows_s = {row["broker_slug"]: row for row in csv.DictReader(io.StringIO(out_csv_s.read_text(encoding="utf-8")))}
        self.assertEqual(rows_s["spokeo"]["subject_name"], "Alex Rivera")
        self.assertEqual(rows_s["spokeo"]["subject_city"], "Sacramento")
        self.assertEqual(rows_s["spokeo"]["subject_contact"], "alex.privacy@example.com")

    def test_agent_safe_commands_emit_zero_subject_pii(self) -> None:
        handle, _, proc = self.init_household("alex_ca", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        pii_tokens = ("Alex Rivera", "Sacramento", "alex.privacy@example.com")
        cmds = [
            ["status", "--vault", handle],
            ["status", "--vault", handle, "--due", "--json"],
            ["record", "--vault", handle, "--broker", "spokeo", "--status", "sent"],
            ["render", "--vault", handle],
            ["update", "--vault", handle, "--cadence-days", "60"],
        ]
        for args in cmds:
            res = self.run_cli(args, today="2026-12-15")
            self.assertEqual(res.returncode, 0, res.stderr)
            combined = res.stdout + "\n" + res.stderr
            for tok in pii_tokens:
                self.assertNotIn(tok, combined, f"Command {args} leaked PII token {tok!r}")

        status_doc = self.get_status_json(handle, due=True, today="2026-12-15")
        self.assertTrue(status_doc["items"])
        for it in status_doc["items"]:
            self.assertIn("opt_out_url", it)
            self.assertTrue(it["opt_out_url"].startswith("https://"))
            self.assertIn("privacy_email", it)

    def test_batch_json_atomic_update_autorender_and_rollback(self) -> None:
        handle, vault_dir, proc = self.init_household("alex_ca", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Freshly initialized dashboard (no urgent/confirmed yet) expands broker queue and wraps CLI in drawer.
        fresh_html = (vault_dir / "checklist.html").read_text(encoding="utf-8")
        self.assertIn("Start Here:", fresh_html)
        self.assertIn("Brokers to Check &amp; Suppress", fresh_html)
        self.assertIn('<details class="cli-drawer">', fresh_html)
        self.assertIn("Finished or hit a blocker?", fresh_html)

        # Atomic batch update + auto-render
        spokeo_url = self.redteam["valid_profile_urls"]["spokeo"][0]
        batch_ok = json.dumps([
            {"ids": [1, 2, 3, 4, 5, 6], "status": "done"},
            {"broker": "cppa-drop", "status": "sent"},
            {"broker": "spokeo", "urls": [spokeo_url]},
            {"broker": "truepeoplesearch", "status": "needs_human", "blocker": "captcha", "notes": "Cloudflare check"},
        ])
        p_ok = self.run_cli(["record", "--vault", handle, "--batch-json", "-"], stdin_text=batch_ok, today="2026-12-15")
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        self.assertIn("Rendered:", p_ok.stdout)
        for pii in ("Alex Rivera", "Sacramento", "alex.privacy@example.com"):
            self.assertNotIn(pii, p_ok.stdout + "\n" + p_ok.stderr)

        st = self.get_status_json(handle, today="2026-12-15")
        self.assertEqual(self.item_by_slug(st, "equifax-freeze")["status"], "done")
        self.assertEqual(self.item_by_slug(st, "cppa-drop")["status"], "sent")
        self.assertEqual(self.item_by_slug(st, "spokeo")["active_profile_count"], 1)
        self.assertEqual(self.item_by_slug(st, "truepeoplesearch")["status"], "needs_human")
        self.assertEqual(self.item_by_slug(st, "truepeoplesearch")["blocker_code"], "captcha")

        # Once priorities exist, dashboard collapses proactive queue and shows Needs Attention + Confirmed Live Exposure
        updated_html = (vault_dir / "checklist.html").read_text(encoding="utf-8")
        self.assertIn("Needs Attention", updated_html)
        self.assertIn("Confirmed Live Exposure", updated_html)
        self.assertIn("Proactive Broker Suppression Queue", updated_html)

        # Atomic rollback on invalid spoofed URL in batch
        batch_bad = json.dumps([
            {"broker": "whitepages", "status": "sent"},
            {"broker": "fastpeoplesearch", "urls": ["https://fastpeoplesearch.com@evil.example/p1"]},
        ])
        p_bad = self.run_cli(["record", "--vault", handle, "--batch-json", "-"], stdin_text=batch_bad, today="2026-12-15")
        self.assertNotEqual(p_bad.returncode, 0)
        st_after = self.get_status_json(handle, today="2026-12-15")
        self.assertEqual(self.item_by_slug(st_after, "whitepages")["status"], "todo", "Batch must roll back atomically")

    def test_daily_calendar_pacing_pii_free_rfc5545_and_optional_hardening(self) -> None:
        handle, vault_dir, proc = self.init_household("alex_ca", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        spokeo_url = self.redteam["valid_profile_urls"]["spokeo"][0]
        self.assertEqual(
            self.run_cli(["record", "--vault", handle, "--broker", "spokeo", "--url-file", "-"], stdin_text=spokeo_url + "\n", today="2026-12-15").returncode,
            0,
        )

        # Without hardening
        p1 = self.run_cli(["render", "--vault", handle, "--pace-daily", "--daily-hour", "10", "--json"], today="2026-12-15")
        self.assertEqual(p1.returncode, 0, p1.stderr)
        doc1 = json.loads(p1.stdout)
        self.assertGreater(doc1["count"], 5)
        self.assertEqual(doc1["events"][0]["date"], "2026-12-16")
        self.assertEqual(doc1["events"][0]["start_hour"], 10)
        self.assertFalse(any(ev["category"] == "hardening" for ev in doc1["events"]))

        # With optional basic security hardening reminders appended at the end
        p2 = self.run_cli(["render", "--vault", handle, "--pace-daily", "--include-hardening", "--json"], today="2026-12-15")
        self.assertEqual(p2.returncode, 0, p2.stderr)
        doc2 = json.loads(p2.stdout)
        self.assertEqual(doc2["count"], doc1["count"] + 3)
        self.assertEqual([ev["category"] for ev in doc2["events"][-3:]], ["hardening", "hardening", "hardening"])

        sched_path = vault_dir / "action-schedule.ics"
        self.assertTrue(sched_path.is_file())
        raw_bytes = sched_path.read_bytes()
        self.assertIn(b"\r\n", raw_bytes)
        self.assertNotIn(b"\r\r\n", raw_bytes)
        self.assertEqual(raw_bytes.count(b"\n"), raw_bytes.count(b"\r\n"))
        ics_text = raw_bytes.decode("utf-8")
        self.assertTrue(ics_text.startswith("BEGIN:VCALENDAR\r\n"))
        self.assertTrue(ics_text.endswith("END:VCALENDAR\r\n"))
        for line in ics_text.split("\r\n"):
            self.assertLessEqual(len(line.encode("utf-8")), 75, f"Unfolded >75 octet ICS line: {line!r}")

        # Strictly PII-free: zero subject PII and zero personal profile URLs in schedule JSON or .ics
        for forbidden in ("Alex Rivera", "Sacramento", "alex.privacy@example.com", spokeo_url, handle):
            self.assertNotIn(forbidden, ics_text)
            self.assertNotIn(forbidden, json.dumps(doc2["events"]))

        # Empty schedule (0 due items, 0 open alerts, no hardening) must not emit an invalid 0-VEVENT calendar
        h_empty, v_empty, p_empty = self.init_household("kid_ca", today="2026-12-15")
        self.assertEqual(p_empty.returncode, 0, p_empty.stderr)
        st_empty = self.get_status_json(h_empty, today="2026-12-15")
        empty_batch = [{"broker": it["broker_slug"], "status": "done"} for it in st_empty["items"]]
        self.assertEqual(
            self.run_cli(["record", "--vault", h_empty, "--batch-json", "-"], stdin_text=json.dumps(empty_batch), today="2026-12-15").returncode,
            0,
        )
        r_empty = self.run_cli(["render", "--vault", h_empty, "--pace-daily", "--json"], today="2026-12-15")
        self.assertEqual(r_empty.returncode, 0, r_empty.stderr)
        doc_empty = json.loads(r_empty.stdout)
        self.assertEqual(doc_empty["count"], 0)
        self.assertIsNone(doc_empty["schedule_ics"])
        self.assertFalse((v_empty / "action-schedule.ics").exists())

    def test_breach_alerts_lifecycle_dlp_dedup_and_dashboard_rendering(self) -> None:
        handle, vault_dir, proc = self.init_household("alex_ca", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # DLP rejects SSN/tokens in alert summary and --url; control chars rejected in --summary; non-HTTPS rejected in --url
        bad_dlp = self.run_cli([
            "alert", "add", "--vault", handle, "--kind", "breach",
            "--source", "Vendor", "--summary", "Leaked SSN 999-" + "00-1234",
        ], today="2026-12-15")
        self.assertNotEqual(bad_dlp.returncode, 0)
        bad_ctrl = self.run_cli([
            "alert", "add", "--vault", handle, "--kind", "breach",
            "--source", "Vendor", "--summary", "Breach \x1b[31mANSI\x1b[0m alert",
        ], today="2026-12-15")
        self.assertNotEqual(bad_ctrl.returncode, 0)
        bad_url = self.run_cli([
            "alert", "add", "--vault", handle, "--kind", "breach",
            "--source", "Vendor", "--summary", "Breach notice", "--url", "javascript:alert(1)",
        ], today="2026-12-15")
        self.assertNotEqual(bad_url.returncode, 0)
        bad_url_dlp = self.run_cli([
            "alert", "add", "--vault", handle, "--kind", "breach",
            "--source", "Vendor", "--summary", "Breach notice",
            "--url", "https://example.com/reset?ssn=999-" + "00-1234",
        ], today="2026-12-15")
        self.assertNotEqual(bad_url_dlp.returncode, 0)

        # Valid breach alert add + idempotent dedup
        args_ok = [
            "alert", "add", "--vault", handle, "--kind", "breach",
            "--source", "Have I Been Pwned",
            "--summary", "Example Corp breach disclosed; rotate password and enable MFA",
            "--url", "https://haveibeenpwned.com/",
        ]
        a1 = self.run_cli(args_ok, today="2026-12-15")
        self.assertEqual(a1.returncode, 0, a1.stderr)
        self.assertIn("Added alert #1", a1.stdout)
        a2 = self.run_cli(args_ok, today="2026-12-15")
        self.assertEqual(a2.returncode, 0, a2.stderr)
        self.assertIn("Already open alert #1", a2.stdout)

        st = self.get_status_json(handle, today="2026-12-15")
        self.assertEqual(st["summary"]["open_alerts"], 1)
        self.assertEqual(len(st["alerts"]), 1)
        html_with_alert = (vault_dir / "checklist.html").read_text(encoding="utf-8")
        self.assertIn("Breach &amp; Inbox Alerts", html_with_alert)
        self.assertIn("Have I Been Pwned", html_with_alert)

        # Resolve alert clears open count, removes open alert section, and shows in Your Wins & Data Removed
        res = self.run_cli(["alert", "resolve", "--vault", handle, "--id", "1"], today="2026-12-16")
        self.assertEqual(res.returncode, 0, res.stderr)
        st_res = self.get_status_json(handle, today="2026-12-16")
        self.assertEqual(st_res["summary"]["open_alerts"], 0)
        self.assertEqual(st_res["wins"]["alerts_resolved"], 1)
        html_resolved = (vault_dir / "checklist.html").read_text(encoding="utf-8")
        self.assertNotIn("<h2>Breach &amp; Inbox Alerts</h2>", html_resolved)
        self.assertIn("Your Wins &amp; Data Removed", html_resolved)
        self.assertIn("Resolved Breach &amp; Inbox Alerts (1)", html_resolved)

    def test_email_queue_verified_recipients_and_update_subject_json(self) -> None:
        handle, vault_dir, proc = self.init_household("alex_ca", today="2026-12-15")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Email queue on self vault returns verified recipients, copy_only=False
        eq = self.run_cli(["render", "--vault", handle, "--format", "email-queue"], today="2026-12-15")
        self.assertEqual(eq.returncode, 0, eq.stderr)
        eq_doc = json.loads(eq.stdout)
        self.assertGreater(eq_doc["count"], 3)
        for msg in eq_doc["emails"]:
            self.assertFalse(msg["copy_only"])
            self.assertIn("@", msg["to"])
            self.assertEqual(msg["from_alias"], "alex.privacy@example.com")
            self.assertIn("Alex Rivera", msg["body"])

        # Assisted adult vault marks email queue copy_only=True
        h_dad, _, p_dad = self.init_household("dad_tx", today="2026-12-15")
        self.assertEqual(p_dad.returncode, 0, p_dad.stderr)
        eq_dad = json.loads(self.run_cli(["render", "--vault", h_dad, "--format", "email-queue"], today="2026-12-15").stdout)
        self.assertTrue(all(msg["copy_only"] for msg in eq_dad["emails"]))

        # Email queue excludes due 90d rechecks (verified_absent / broker_confirmed / not_found) and email_click blockers,
        # while keeping relisted and captcha-blocked email brokers actionable.
        st_all = self.get_status_json(handle, today="2026-12-15")
        email_slugs = [slug for msg in eq_doc["emails"] for slug in msg["broker_slugs"]]
        self.assertGreaterEqual(len(email_slugs), 5)
        s_abs, s_conf, s_nf, s_click, s_rel = email_slugs[:5]
        self.assertEqual(self.run_cli(["record", "--vault", handle, "--broker", s_abs, "--status", "verified_absent"], today="2026-12-15").returncode, 0)
        self.assertEqual(self.run_cli(["record", "--vault", handle, "--broker", s_conf, "--status", "broker_confirmed"], today="2026-12-15").returncode, 0)
        self.assertEqual(self.run_cli(["record", "--vault", handle, "--broker", s_nf, "--status", "not_found"], today="2026-12-15").returncode, 0)
        self.assertEqual(self.run_cli(["record", "--vault", handle, "--broker", s_click, "--status", "needs_human", "--blocker", "email_click"], today="2026-12-15").returncode, 0)
        self.assertEqual(self.run_cli(["record", "--vault", handle, "--broker", s_rel, "--status", "relisted"], today="2026-12-15").returncode, 0)
        # Advance 100 days so verified_absent/broker_confirmed/not_found become due for 90d recheck
        eq_later = json.loads(self.run_cli(["render", "--vault", handle, "--format", "email-queue"], today="2027-03-30").stdout)
        queued_later_slugs = {slug for msg in eq_later["emails"] for slug in msg["broker_slugs"]}
        for excluded in (s_abs, s_conf, s_nf, s_click):
            self.assertNotIn(excluded, queued_later_slugs)
        self.assertIn(s_rel, queued_later_slugs)

        # update --subject-json - must NOT mutate subject.json on disk when another option fails validation
        bad_subj = json.dumps({
            "full_name": "Should Not Persist",
            "city": "Sacramento",
            "contact_alias": "nope@example.com",
        })
        bad_up = self.run_cli(
            ["update", "--vault", handle, "--subject-json", "-", "--cadence-days", "0"],
            stdin_text=bad_subj,
            today="2026-12-16",
        )
        self.assertNotEqual(bad_up.returncode, 0)
        self.assertNotIn("Should Not Persist", (vault_dir / "subject.json").read_text(encoding="utf-8"))

        # update --subject-json - updates typo in-place and refreshes checklist.html without emitting PII
        new_subj = json.dumps({
            "full_name": "Alex M. Rivera",
            "city": "San Francisco",
            "contact_alias": "alex.updated@example.com",
        })
        up = self.run_cli(["update", "--vault", handle, "--subject-json", "-"], stdin_text=new_subj, today="2026-12-16")
        self.assertEqual(up.returncode, 0, up.stderr)
        self.assertNotIn("Alex M. Rivera", up.stdout + up.stderr)
        self.assertNotIn("alex.updated@example.com", up.stdout + up.stderr)
        html_updated = (vault_dir / "checklist.html").read_text(encoding="utf-8")
        self.assertIn("Alex M. Rivera", html_updated)
        self.assertIn("alex.updated@example.com", html_updated)


if __name__ == "__main__":
    unittest.main()
