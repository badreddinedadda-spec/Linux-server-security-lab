# Phase 3: Attack Simulation & Threat Detection

Same server, two states, same attack replayed on each, using VM snapshots. Attacker: Kali Linux (10.10.111.5). Admin workstation: Windows (10.10.111.3, excluded from bans via `ignoreip`).

## Threat model

| Stage | MITRE ATT&CK | Tool |
|---|---|---|
| Reconnaissance | T1595 (Active Scanning) | Nmap (Phase 1) |
| Brute force | T1110 (Brute Force) | Hydra |
| Initial access | T1078 (Valid Accounts) | SSH login |

## Snapshots used

| Snapshot | State |
|---|---|
| `baseline-before-updates` | Password login enabled, UFW with no rate limit (used as "before-attack" state — see note below) |
| `hardened-phase2-final` | Key-only SSH, UFW rate-limited to lab subnet, Apache headers set |

Note: `after-updates-before-ssh-hardening` was found to already contain the hardened SSH config (a snapshot-tree mix-up from earlier troubleshooting), so `baseline-before-updates` was used instead as the pre-attack state. It is equally valid for this purpose: what matters for the attack is that password login is enabled and SSH has no rate limit, which both snapshots before hardening share.

## Attack 1: before hardening

- Tool: Hydra v9.6, `-L userlist.txt -P passlist-small.txt ssh://10.10.111.8 -t 2 -W 5`
- Result: password found (`bb`, deliberately placed last in the wordlist) after 792 failed attempts.
- Evidence: `hydra-before.txt`, `auth-attack-before.txt` (792 `Failed password` entries from 10.10.111.5, confirmed by sequence position: the successful `Accepted` line is the very last line of the journal excerpt, immediately preceded by the long run of failures from the same source).
- Clock note: Kali and Ubuntu clocks were not synchronized at the time (confirmed via `timedatectl`), so timestamps between the two machines' logs did not line up. The journal's internal line order (not timestamps) was used to confirm which `Accepted` entry matched the Hydra run.
- Why: DRAFT, rewrite in your own words.

## Attack 2: after hardening

- Same tool, same wordlists, same attacker, replayed on `hardened-phase2-final`.
- Result: Hydra refused immediately — `target does not support password authentication (method reply 4)`. The attack failed at the SSH protocol level, before a single password guess was possible.
- Rate-limit check (independent of Hydra): a burst of 8 quick SSH connections from Kali. Tries 1–5: `Permission denied (publickey)` (reached authentication, no valid key on the attacker). Tries 6–8: `Connection refused` (UFW rate limit, confirmed by kernel log pattern matching Phase 2's `[UFW LIMIT BLOCK]`).
- Evidence: `hydra-after.txt`, `auth-attack-after.txt`, `ufw-limit-attack-after.txt`.
- Why: DRAFT, rewrite in your own words.

## Fail2ban: automatic defense

- Config (`/etc/fail2ban/jail.local`): `backend = systemd` (SSH logs live in the journal, not `/var/log/auth.log`), `filter = sshd[mode=aggressive]` (needed because OpenSSH 10.2 logs key-based rejections as `Connection closed by authenticating user ... [preauth]`, which the default filter does not match), `maxretry = 3`, `findtime = 5m`, `bantime = 1h`, `ignoreip = 127.0.0.1/8 10.10.111.3`.
- Test: 4 connection attempts without a valid key from Kali.
- Result: `fail2ban-client status sshd` showed `Currently banned: 1`, `Banned IP list: 10.10.111.5`. Confirmed independently in the firewall itself (`nft list set inet f2b-table addr-set-sshd` → `elements = { 10.10.111.5 }`) and in `/var/log/fail2ban.log` (`NOTICE [sshd] Ban 10.10.111.5`). Unbanned afterwards to restore normal lab access.
- Why: DRAFT, rewrite in your own words.
- Evidence: `fail2ban-status.txt`, `fail2ban-log.txt`, `fail2ban-nft-ban.txt`, `fail2ban-jail-config.txt`

## auditd: file integrity monitoring

- Rule: `auditctl -w /etc/ssh/sshd_config -p wa -k sshd_config_changes` — watches the SSH config file for writes and attribute changes.
- Test: `touch /etc/ssh/sshd_config`.
- Result: `ausearch -k sshd_config_changes` logged two events: the rule's own creation (`CONFIG_CHANGE ... op=add_rule`) and the test write (`SYSCALL ... comm="touch" ... auid=1000`), both tagged with the acting user's audit ID.
- Why: DRAFT, rewrite in your own words.
- Evidence: `audit-sshd-config.txt`, `audit-rules.txt`

## Detection script (rule-based, no external tool)

- `scripts/detect-bruteforce.sh`: reads the SSH journal, extracts source IPs from `Failed password` and `Connection closed by authenticating` lines, counts occurrences per IP, and flags any IP at or above a threshold (3) as `ALERT`.
- Result: correctly flagged the attacker (`10.10.111.5`, 49 events) but also flagged two false positives: the admin workstation (`10.10.111.3`, 25 events, from manual troubleshooting during the project) and the server itself (`10.10.111.8`, 3 events, local/loopback activity).
- Limitation (important, state this clearly in the report): a fixed-threshold rule cannot distinguish an attacker from a legitimate user who simply failed several times. A more complete system would exclude known admin addresses (an `ignoreip`-style allowlist, as used in Fail2ban) or analyze additional signals (targeted username, request rate, time pattern) rather than a raw count.
- Evidence: `scripts/detect-bruteforce.sh`, `detection-script-output.txt`

## Before / after summary (Phase 3)

| Metric | Before | After |
|---|---|---|
| Hydra result | Succeeded (password found after 792 attempts) | Refused — SSH rejects password auth at the protocol level |
| SSH connections in a quick burst | Unlimited | 5 reach authentication, then `Connection refused` from try 6 |
| Automatic IP banning | Not installed | Fail2ban bans after 3 failures in 5 minutes |
| File integrity monitoring | None | auditd watches `sshd_config` for changes |
| Detection capability | None | Custom script flags high-failure-count IPs (with known false-positive limitation) |

## Still to do / known limitations

- Rewrite every `Why:` line above in your own words.
- The detection script's false positives (admin IP, loopback) should be explained in the final report, not hidden.
- Clock synchronization between Kali and Ubuntu was unreliable during testing; sequence-based log analysis was used as a workaround, not a permanent fix.
