# Personal and Family Security Hardening Guide (December 2026 Baseline)

Data-broker removal reduces public exposure, but it does not block account takeover, phishing, or SIM-swap attacks. Use these general, vendor-neutral practices to help manage your own security alongside your `data-broker-kit` workflow.

> **Disclaimer:** This guide is general educational information, not legal or professional security advice. Following these steps does not guarantee prevention of account takeover or fraud. Evaluate each step for your own situation; every account or device change is solely your responsibility at all times.

> **Vault rule:** Never store passwords, PINs, SSNs, DOBs, government IDs, or MFA recovery codes in a `data-broker-kit` vault or in an AI chat.

## 1. Passwords and Password Managers (NIST SP 800-63B-4)

- Use a reputable password manager (such as 1Password, Bitwarden, or your OS Passwords app).
- Generate a unique random password (16+ characters) or a 4+ word passphrase for every account.
- Do not rotate passwords on a fixed schedule unless a breach or compromise occurs.
- Check your email addresses for known breaches on `Have I Been Pwned` and replace any exposed passwords.

## 2. Passkeys and Phishing-Resistant MFA (FIDO2 / WebAuthn)

- Turn on synced or device-bound **passkeys** wherever a service supports them.
- For high-value accounts, register **two hardware security keys** (one primary key and one offline backup key).
- Harden these accounts first: primary email, password manager, Apple/Google/Microsoft account, and financial institutions.

## 3. Replace SMS 2FA and Protect Recovery Codes

- Use an authenticator app (TOTP) whenever passkeys or hardware security keys are unavailable.
- Remove SMS and voice-call 2FA when a stronger method exists.
- Store backup recovery codes in your password manager or printed offline in a physical safe. Never save them in `data-broker-kit`.

## 4. Carrier Port-Out Lock (SIM-Swap Defense)

- Set a strong carrier account PIN that differs from your device passcode.
- Turn on your carrier's number lock or port-out protection:
  - **AT&T:** Wireless Account Lock
  - **T-Mobile:** Account Takeover Protection
  - **Verizon:** Number Lock

## 5. Email Aliases and Secondary Phone Numbers

- Separate banking and primary logins from retail, loyalty, and public forms.
- Use unique email aliases (such as iCloud Hide My Email, Proton Pass / SimpleLogin, Fastmail Masked Email, or DuckDuckGo Email Protection).
- Use a secondary or VoIP phone number for merchants and public forms so your carrier number stays private.

## 6. Device, OS, and Encryption Hygiene

- Turn on automatic OS and browser security updates.
- Use a strong device passcode (6+ digits or alphanumeric) and turn on full-disk encryption (FileVault on macOS, BitLocker on Windows, or built-in mobile encryption).
- Enable Find My and remote wipe on phones and laptops.
- Hide sensitive notification and 2FA code previews on Lock Screens.
- For higher-risk users, turn on **Apple Lockdown Mode** or **Android Advanced Protection**.

## 7. Browser and Network Privacy

- Turn on **HTTPS-Only Mode** and built-in tracking protection.
- Enable **Global Privacy Control (`Sec-GPC: 1`)** in your browser or privacy extension.
- Enable **DNS-over-HTTPS (DoH)** in your browser or OS network settings.
- Remove browser extensions that you do not actively need.

## 8. Identity and Financial Locks (Beyond Credit Freezes)

- Request an **IRS Identity Protection PIN (IP PIN)** at `https://www.irs.gov/` to help prevent fraudulent tax filings.
- Claim your `https://www.ssa.gov/` (`my Social Security`) account and **USPS Informed Delivery** early to reduce the risk of attackers claiming them first.
- Turn on real-time transaction and login alerts for every bank account and credit card.

## 9. AI and Clipboard Hygiene (2026)

- Turn off or limit cloud clipboard sync (such as Universal Clipboard) when copying personal data or notices.
- Keep SSNs, DOBs, government IDs, passwords, and MFA recovery codes out of AI chats.
- Run the 5-second canary test in [`host-configs/verify-isolation.md`](../host-configs/verify-isolation.md) before giving an AI agent shell access on a computer with local vaults.

## 10. Family, Assisted-Adult, and Minor Hardening

- Give each family member a separate OS user account and separate browser profile.
- Agree on a private **family verification passphrase** to help defend against AI voice-cloning and emergency impersonation scams.
- Coach assisted adults never to read one-time verification codes aloud to inbound callers, even when caller ID shows a bank or family member.
