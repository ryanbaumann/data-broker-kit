# Antigravity Host Isolation Guide

Configure Google Antigravity before you use an AI agent on a computer that stores `data-broker-kit` vaults.

## Required Settings

Antigravity evaluates rules in strict order: `Deny > Ask > Allow`.

1. **Keep Permission Preset on `Request Review`.**
   - `Request Review` enables the native OS Terminal Sandbox and prompts on out-of-sandbox or network access.
   - Avoid `Auto` (it can auto-approve outside-workspace reads).
   - Never use `Turbo` (it disables the Terminal Sandbox).
2. **Disable Non-Workspace File Access.**
   - In the Antigravity IDE or App settings, set **Non-Workspace File Access** to `deny`.
   - In `~/.gemini/antigravity-cli/settings.json`, set:
     ```json
     {
       "allowNonWorkspaceAccess": false
     }
     ```
3. **Keep Native OS Terminal Sandboxing Enabled.**
   - macOS uses Seatbelt (`sandbox-exec` / SBPL).
   - Linux uses Kernel Namespaces.
   - Windows uses AppContainer (Windows 11 24H2 or newer).

## Vault Path Protection Caveat

Default OS sandbox profiles block sensitive directories such as `~/.ssh` and `~/.config`, and restrict writes to the workspace and temp folders. Do not assume the default profile blocks reads of `~/.local/share/data-broker-kit` (or `%LOCALAPPDATA%\data-broker-kit` on Windows) on your OS version.

Run the 5-second canary test in [`verify-isolation.md`](verify-isolation.md) to check both built-in file tools and shell commands before you mix Antigravity with local vaults.

## Official References

- [Antigravity Permissions](https://antigravity.google/docs/permissions)
- [Antigravity Sandbox](https://antigravity.google/docs/sandbox)
- [Antigravity SDK Policies](https://antigravity.google/docs/sdk/policies)
