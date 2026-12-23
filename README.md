<!-- CP-AUDIT-USER-GUIDE -->
# CP Audit + CP Harden 1.4

> **Newer scripts:** for practice, use [cyberpatriot-script-tests](https://github.com/jyu6058-eng/cyberpatriot-script-tests) instead.
> It has tested Linux (Mint 21, Debian 12, Ubuntu 22.04 and 24.04) and FreeBSD 14 scripts. This repository is an older, separate version
> without those fixes. **Practice only**: the CyberPatriot rules do not allow AI-made scripts in competition rounds.

**Copy one file, [cp-audit.sh](cp-audit.sh), to a trusted directory inside a disposable practice VM.** It includes the README reader, the expanded audit, and the hardening policies. Use `sh` with Unix line endings. Preserve evidence and take a VM snapshot before applying anything. Keep a working local administrator console open.

| Action | Debian, Ubuntu or Linux Mint | FreeBSD root console |
|---|---|---|
| Audit without hardening | `sudo sh cp-audit.sh --all` | `sh cp-audit.sh --all` |
| Preview all supported changes | `sudo sh cp-audit.sh --harden --full --preview` | `sh cp-audit.sh --harden --full --preview` |
| Apply the base policy and verify | `sudo sh cp-audit.sh --harden` | `sh cp-audit.sh --harden` |
| Request all automated policies | `sudo sh cp-audit.sh --harden --full` | `sh cp-audit.sh --harden --full` |
| Interactive Linux companion | `sudo sh cp-audit.sh --guided` | Linux only |
| Recover a previous run | `sudo sh cp-audit.sh --harden --undo RUN_ID` | `sh cp-audit.sh --harden --undo RUN_ID` |

The alternate [cp-harden.sh](cp-harden.sh) launcher selects hardening by default. `sh cp-harden.sh --full` and `sh cp-audit.sh --harden --full` request the same actions. The smaller `cp-freebsd.sh` is the prior native audit-only entry point with its separate permission options. Use `cp-audit.sh` for the new combined workflow.

**Practice only.** This is AI-assisted training material for disposable practice VMs. Keep it out of competition rounds. See the [CP-19 Rules Book, sections 3009–3011](https://www.uscyberpatriot.org/app/uploads/2026/09/CP19_RulesBook_Final-_-2-Sep-2026.pdf#page=31) and [verification results](TEST-RESULTS.md). Keep your scenario files, reports and recovery folders private.

## Download and preview

[Download cp-audit.sh](https://github.com/jyu6058-eng/cp-harden/releases/download/v1.4/cp-audit.sh) from the [public release](https://github.com/jyu6058-eng/cp-harden/releases/tag/v1.4). No GitHub login or token is required. For an offline VM, transfer the file from a trusted host and use the commands above.

On Linux with `curl`, this command downloads the script into a new temporary directory, checks its SHA-256 digest and previews the full plan.

```sh
d=$(mktemp -d) && curl -qfsSL https://github.com/jyu6058-eng/cp-harden/releases/download/v1.4/cp-audit.sh -o "$d/cp-audit.sh" && [ "$(sha256sum "$d/cp-audit.sh" | cut -d ' ' -f1)" = "0f8a8b25012934d8ec6753cb111efb159ec75d629ca0075eb9be8d026e970f7a" ] && sudo sh "$d/cp-audit.sh" --harden --full --preview
```

From a FreeBSD root console, use the base system tools.

```sh
d=$(mktemp -d /tmp/cp.XXXXXXXX) && fetch -o "$d/cp-audit.sh" https://github.com/jyu6058-eng/cp-harden/releases/download/v1.4/cp-audit.sh && [ "$(sha256 -q "$d/cp-audit.sh")" = "0f8a8b25012934d8ec6753cb111efb159ec75d629ca0075eb9be8d026e970f7a" ] && sh "$d/cp-audit.sh" --harden --full --preview
```

After checking the preview and taking a snapshot, use `sudo sh "$d/cp-audit.sh" --harden --full` in the same shell. Omit `sudo` at a FreeBSD root console. FreeBSD needs no Python or Bash. The Linux hardener requires `/usr/bin/python3` and targets Python 3.7 or later. The expanded Linux audit uses Bash. Installation and live availability of additional utilities determine which actions are possible.

## How the local scenario controls the plan

The reader searches common desktop, home, document, system and application folders. It handles common plain text, Markdown and HTML lists and simple local document references in desktop shortcuts. Optional `pdftotext` can extract searchable PDFs. It never runs the README or launches a shortcut. A local document may still be misleading. Check the lists and any written exceptions before applying.

```text
Authorized Administrators:
ava

Authorized Users:
sam
tracy

Critical Services:
OpenSSH
nginx

Prohibited Software: hydra, john
```

The ordinary audit still runs if the README is missing. Hardening requires one recognized, unambiguous document with separate administrator, ordinary user and critical service sections. The administrator list must contain a name. An explicit `None` is accepted for users or services, although some individual actions require more information. Select the correct file with `--readme /absolute/path/to/README.html` if copies disagree. Partial or ambiguous parsing blocks hardening. The reader cannot authenticate a README or interpret every free-form exception.

The optional prohibited software list uses exact supported tool names under a simple text heading, either inline and comma-separated or one per line. Ambiguous forms and unsupported names can suppress the entire list. FreeBSD supports a smaller fixed set. Service roles, ordinary package findings, media extensions and guessed names never authorize automatic deletion.

## How the supplied Linux companion was integrated

| Checklist area | Audit and action |
|---|---|
| Hosts overrides | Inspect `HOST_OVERRIDE`. Guided mode can back up and open the hosts file for manual editing. |
| Root login | Check empty and unlocked password fields. Guided mode offers a root password lock after an alternate admin check and confirmation. |
| File permissions | Tighten eligible account databases, directories, service configs, histories and sticky bits. Keep stricter existing modes. Startup files and sudoers needing review are excluded from the automatic profile. |
| Kernel | Compare 19 Linux settings. A smaller set of locally available protections can be applied live and persisted. Routing, redirect and reverse-path policy remain review items. |
| LightDM | Inspect automatic and guest login. Write supported seat defaults and update eligible main configuration. Review overrides and kiosk requirements. |
| Firewall | Audit UFW and available kernel input policy. The automated option uses a separate nftables table on eligible clean Linux hosts. Guided mode offers UFW separately. |
| Passwords | Check 90/7/14 aging defaults and existing human accounts, empty-password rules, history and complexity. The base profile tightens defaults, preserves stricter values and configures active pwquality with at least 14 characters and all four class credits. Guided mode can offer existing-account aging and limited PAM edits. |
| Updates | Report local APT candidates when available. `--updates` configures periodic upgrades if the utility is present. Guided mode can refresh package lists, install dependencies and run an interactive upgrade. |
| SSH | Check effective or static configuration, preserve ports and validate changes with `sshd -t`. Guided mode can offer root and X11 restrictions, or stopping an unnecessary service. Review includes and conditional blocks. |
| Packages, media and users | Compare users and admins to the roster, flag review packages and preserve required roles. List media, including WAV. Guided package purges require explicit prohibitions, an isolated APT plan and confirmation. There is no blanket media deletion or automatic dependency cleanup. |

Linux [login.defs](https://manpages.debian.org/bookworm/login/login.defs.5.en.html) affects new accounts. Existing accounts may keep different values. Check [pwquality](https://manpages.debian.org/bookworm/libpwquality-common/pwquality.conf.5.en.html) and PAM arguments for effective enforcement. Changes to SSH, nginx, Apache, LightDM and similar services are staged without an automatic restart. Validate configurations and test required services at the next reload. A verified file write does not establish service health.

## Optional profiles and risks

**Base hardening** includes the permission plan, selected live kernel changes, persistent settings and eligible configuration files. If a file first required a permission repair, inspect its content before a second run. This prevents an atomic replacement from invalidating that run’s original permission journal.

**Full hardening** requests all four options below. It can affect access and future automatic updates. Review the preview at the local console. Each option can be selected separately, for example `sudo sh cp-audit.sh --harden --software --preview`.

- `--accounts` on Linux can expire and lock an unlisted human login and remove supplemental sudo membership from a listed non-admin. Checks include a complete roster, alternate sudo access, conventional local homes, active processes, caller identity and service accounts. These checks cannot guarantee access. `--deny-users name,name` narrows password locks to explicit names. It does not narrow the separate sudo review. No account deletion or password reset.
- `--software` sets mode 000 on supported explicitly prohibited executable files after verification. The package remains installed. Existing processes, copies and alternative paths may still work. A package update can restore access.
- `--firewall` on Linux requires local console access, supported and active critical listeners, nftables, systemd, a clean firewall and a non-routing host. It preserves identified critical ports and detected SSH listeners, permits return traffic and installs a separate boot unit. Other inbound traffic can be blocked. Unknown services, routing, remote sessions, existing rules and missing tools can prevent application. Use the original run to undo a managed policy. Do not stack firewall managers.
- `--updates` on Linux writes APT periodic settings without running an upgrade immediately. Scheduled upgrades may later change software. Review trusted sources and apt configuration first.

**FreeBSD** uses native shell tools. It supports eligible permission repairs, selected sysctl settings, weak login-class defaults and a checked capability database rebuild, validated SSH settings and nginx version disclosure controls. Local password locking requires explicit `--deny-users` and further eligibility checks. It does not remove SSH keys. Supported prohibited executables can be restricted under `/usr/local/bin`. PF/IPFW rules, package updates, account expiry and wheel membership remain manual.

**Guided Linux mode** starts with a confirmation, runs the permission and runtime plan and then asks about higher-impact changes. The base configuration policy still runs. Use it separately from `--full`. It needs a trusted local console and a fresh VM snapshot. Guided package operations can run maintainer scripts, change dependencies and restart services. Root locks, existing-account aging, live firewall actions, manual file edits and software changes may require snapshot recovery. No public download or background package installation occurs in the ordinary audit.

## Reports, rechecks and recovery

The console prints a folder under `/root/cp-harden.*`. It contains before and after JSON and text reports, the selected policy lists, action logs and recovery data. Preview writes private reports and scratch files without changing security settings. Audit reports can contain sensitive names, paths and service details. Keep these folders private. If using the optional guided mode, retain the terminal output as well.

Run the exact printed recovery command as root. Restore in reverse run order on the same guest, preferably during the same boot. Recovery checks identity, current contents or mode before restoring supported items. A conflict leaves the changed object alone. A crash between a change and its verification can leave a pending entry. Review the run folder, `/root/.cp-audit` and `/root/.cp-harden-lock` before retrying. A snapshot is the recovery method for unjournaled actions.

Exit 0 means the requested workflow finished. Read all SKIP and REVIEW messages. Exit 2 indicates a rejected invocation, unsafe prerequisite or incomplete scenario. Exit 3 means at least one requested module was withheld, conflicted or failed verification. Other changes may already be applied.

For an independent report, run `sudo sh cp-audit.sh --all --json /root/check.json -o /root/check.txt` with unused output filenames. Use `--core-only` to skip the longer Bash pass, `--evidence` for selected terminal-only excerpts, or `--root /mnt/guest` for a static read-only mounted tree. The legacy `--apply` and `--kernel` flags are separate advanced operations with a broader mode plan and different recovery IDs. Use `--harden` for the README-controlled workflow.
