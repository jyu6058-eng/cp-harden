# CP Audit and CP Harden 1.4 verification

The tests used synthetic local scenarios, mock tools and disposable QEMU guests with no network adapter. The guest cases used temporary filesystems. The tests did not alter any competition or practice disks.

| Environment | Result |
|---|---|
| Host, Python | 61 tests passed. These include 37 audit tests, 10 account tests, 6 firewall tests and 8 policy tests. Account and firewall operations used test doubles. |
| Minimal Debian 12 guest, Python 3.11 | 37 audit tests and all 18 Linux scenario tests passed. The 37 repeat the audit tests above. |
| Debian hardening | Missing README blocked changes. Audit, preview, apply, repeat and recovery passed. A second apply found no further eligible changes in the test fixture. |
| Debian full mode | Missing account and firewall prerequisites produced an explicit partial result with exit code 3. Other eligible changes applied and were restored with the recovery command. |
| Debian guided mode | A terminal test declined the initial prompt and verified that no policy file was created. A second run accepted the base changes, reached the hosts and UFW prompts, declined optional actions and restored the base changes. Noninteractive use was rejected. |
| FreeBSD 15.1 guest | The combined command ran with native shell tools and no Python or Bash. Missing README handling, preview, apply, repeat, undo, protected exceptions and refusal to overwrite subsequent edits passed. |

## What changed in the guests

- Debian tests checked permissions on a synthetic shadow database, aging defaults, the file creation mask, an active pwquality test configuration, a LightDM drop-in, persistent kernel settings and nginx version disclosure. A harmless executable stood in for an explicitly prohibited package. Its mode was restricted and then restored.
- FreeBSD tests checked the sticky bit on a temporary directory, weak password defaults and creation masks in `login.conf`, rebuilding its capability database, persistent kernel settings, nginx configuration and a reversible restriction on a dummy executable. A required-service conflict prevented the restriction.

## Repeating the included tests

Run these commands from a clean checkout or extracted archive. They exercise the bundled fixtures. The custom QEMU boot images and guest orchestration are separate from these tests.

On Linux with Python 3 and Bash, use

```sh
python3 -B -m unittest discover -s . -p 'test*.py'
sh test_scenario.sh ./cp-audit.sh linux
```

On FreeBSD, use

```sh
sh test_scenario.sh ./cp-audit.sh freebsd
sh test_freebsd.sh ./cp-audit.sh
```

## Limits

The guest tests did not cover a live firewall rollout, locking real accounts, package upgrades, an SSH restart, all guided choices or the health of a full desktop after reboot. The minimal Debian guest lacked some optional system tools. There was no separate Mint, Ubuntu or VMware run and no scoring engine test. These results do not predict competition scores. Use a disposable practice VM, check the parsed roster and critical services, take a snapshot and review the preview before applying changes. Some interactive and scheduled changes require snapshot recovery.
