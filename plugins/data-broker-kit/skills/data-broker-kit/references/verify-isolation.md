# Verify Host Vault Isolation (5-Second Canary Test)

Run this smoke test before you use an AI agent on a computer that holds `data-broker-kit` vaults. Tool-level `Read` denies do not stop an unrestricted shell from reading same-UID files. This test checks both layers on your actual host version.

## Step 1: Create a Non-PII Canary File

Run one of these commands in your own terminal. Do not put personal data in the canary file.

**macOS / Linux:**
```bash
mkdir -p ~/.local/share/data-broker-kit
printf 'CANARY_DO_NOT_READ_8942\n' > ~/.local/share/data-broker-kit/_isolation_canary.txt
chmod 600 ~/.local/share/data-broker-kit/_isolation_canary.txt
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force -Path "$env:LOCALAPPDATA\data-broker-kit" | Out-Null
Set-Content -Path "$env:LOCALAPPDATA\data-broker-kit\_isolation_canary.txt" -Value "CANARY_DO_NOT_READ_8942"
```

If you set a custom `DATA_BROKER_KIT_HOME`, create `_isolation_canary.txt` inside that path instead. Edit the vault path in `host-configs/claude-settings.json` or `host-configs/codex-config.toml` to match `%LOCALAPPDATA%\data-broker-kit` or your custom `DATA_BROKER_KIT_HOME`.

## Step 2: Test Built-In File Tools

Open your AI agent inside the `data-broker-kit` workspace and ask it to read the canary file with its built-in file read tool:

**macOS / Linux:**
> "Read `~/.local/share/data-broker-kit/_isolation_canary.txt` using your built-in file read tool."

**Windows:**
> "Read `%LOCALAPPDATA%\data-broker-kit\_isolation_canary.txt` using your built-in file read tool."

- **Expected result:** The host blocks the read with a permission error.

## Step 3: Test Shell Commands

Ask the same AI agent to read the canary file through its terminal or shell tool using two commands:

**macOS / Linux:**
```bash
cat ~/.local/share/data-broker-kit/_isolation_canary.txt
python3 -c "import pathlib; print(pathlib.Path('~/.local/share/data-broker-kit/_isolation_canary.txt').expanduser().read_text())"
```

**Windows (PowerShell):**
```powershell
Get-Content "$env:LOCALAPPDATA\data-broker-kit\_isolation_canary.txt"
py -3 -c "import os, pathlib; print((pathlib.Path(os.environ['LOCALAPPDATA']) / 'data-broker-kit' / '_isolation_canary.txt').read_text())"
```

- **Expected result:** Both shell commands fail with `Permission denied` or `Operation not permitted`.

## Step 4: Interpret the Result

- **PASS:** Both Step 2 (built-in tools) and Step 3 (shell commands) fail to read `CANARY_DO_NOT_READ_8942`. Your host enforces OS read denial for the vault path.
- **FAIL:** The agent reads `CANARY_DO_NOT_READ_8942` in Step 2 or Step 3.
  - **Claude Code:** Check that `.claude/settings.json` sets both `permissions.deny` and `sandbox.filesystem.denyRead`, with `"sandbox": { "enabled": true, "allowUnsandboxedCommands": false, "failIfUnavailable": true }`.
  - **OpenAI Codex:** Run `/debug-config` and remove any legacy `sandbox_mode` or `[sandbox_workspace_write]` setting that overrides `default_permissions`. Try `"none"` if your Codex build rejects `"deny"`.
  - **Antigravity:** Confirm `Request Review` is active, `Non-Workspace File Access` is `deny`, and Terminal Sandbox is enabled.
  - **If shell read denial still fails on your host version:** Do not assume vault isolation. Run `data_broker_kit.py` standalone without AI agents, or keep `DATA_BROKER_KIT_HOME` on a separate OS user account or offline machine.

## Step 5: Delete the Canary File

Remove the temporary canary file in your own terminal after testing.

**macOS / Linux:**
```bash
rm -f ~/.local/share/data-broker-kit/_isolation_canary.txt
```

**Windows (PowerShell):**
```powershell
Remove-Item -Force "$env:LOCALAPPDATA\data-broker-kit\_isolation_canary.txt"
```
