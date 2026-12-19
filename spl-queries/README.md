# SPL Query Pack — Splunk-style detections for the SOC Log Triage Console

Ten Splunk SPL queries that mirror the detections in this repo's SOC Log Triage Console ("The Watchtower"), written against a synthetic dataset included here.

**Honesty note:** this is Splunk-*style* SPL written against synthetic data, expressing the same detection logic as my log-triage project. It is **not** production Splunk experience and does not claim any: no Splunk deployment was used to produce it. What it proves is detection logic translated into SPL — thresholds, aggregation, scoring — which is the transferable skill. Field names follow common CIM-ish conventions (`src_ip`, `user`, `host`, `action`); adapt index/sourcetype/field names to your environment.

## Console ↔ SPL mapping

| # | Query | Console type (base score) | Detection idea |
|---|---|---|---|
| 01 | `01-brute-force.spl` | brute_force (40) | ≥20 failures / user+IP / 10m |
| 02 | `02-failures-then-success.spl` | failed_login → brute_force | ≥5 failures then success / 30m |
| 03 | `03-privilege-escalation.spl` | priv_escalation (50) | Win 4672/4728/4732/4756 outside change window |
| 04 | `04-malware-and-ransomware.spl` | malware_alert (45) | EDR detections + mass-rename burst |
| 05 | `05-suspicious-process-tree.spl` | suspicious_process (35) | Office app → shell/script host, `-enc` flagged |
| 06 | `06-dns-tunnelling.spl` | dns_anomaly (30) | ≥50 queries/10m with avg label ≥40 chars |
| 07 | `07-port-scan.spl` | port_scan (25) | ≥50 distinct ports or ≥10 hosts / 10m |
| 08 | `08-data-exfiltration.spl` | data_exfiltration (55) | ≥500 MB outbound / 15m |
| 09 | `09-impossible-travel.spl` | extension (not in console seeds) | Same user, 2 countries, <2h |
| 10 | `10-console-severity-score.spl` | all types | Console `severityScore()` replicated in SPL, same bands |

Console scoring being replicated in #10: base per type (exfil 55, priv-esc 50, malware 45, brute force 40, suspicious process 35, DNS 30, port scan 25, policy 20, failed login 15, heartbeat 0) +20 success, +15 at 50+ occurrences (+10 at 10+), +15 critical asset, +10 known-bad IP, −10 expected/allow-listed. Bands: Critical ≥70 · High ≥50 · Medium ≥30 · Low ≥10 · Info <10.

## Per-query notes (fields assumed · tuning)

1. **Brute force** — fields: `action, user, src_ip, host`. Tune the 20/10m threshold per auth source (VPN vs web). Pair with #02 for the "did one succeed?" follow-up.
2. **Failures then success** — same fields. The 30m bin is coarse; production version would use `transaction` or streamstats for exact sequencing. Severity High regardless of count — a success after a burst is the signal.
3. **Privilege escalation** — fields: `EventCode, user, host`. Replace the change-window hours and the allow-listed account with your environment's. 4728/4732/4756 are group-add events; 4672 is special logon.
4. **Malware/ransomware** — fields: `signature, action, files_affected`. Rename-burst detection via `files_affected` is a stand-in; real EDR telemetry would count rename operations directly.
5. **Process tree** — fields: `parent_process, process, command_line`. Encoded-command flag raises to Critical. Allow-list signed admin scripts by hash/path in production.
6. **DNS tunnelling** — fields: `dns_query, dns_domain, query_type, host`. Label-length average is a cheap entropy proxy; production would add Shannon entropy + rare-domain scoring. TXT weighting included.
7. **Port scan** — fields: `src_ip, dest_port, dest_ip`. Approved scanner excluded by IP (`10.4.1.50` — replace). Distinct-count thresholds beat raw volume for scan detection.
8. **Exfiltration** — fields: `bytes_out, dest_ip, host, user, direction`. 500 MB/15m is a demo threshold; baseline per-server egress before alerting in production.
9. **Impossible travel** — fields: `user, country, src_ip` (country from GeoIP lookup in real Splunk). VPN egress points cause false positives; allow-list corporate VPN countries.
10. **Severity score** — fields mirror the console event model (`event_type, success, count, asset, known_bad, expected`). Deliberately identical arithmetic to `app.js` `severityScore()` so console and SPL agree.

## Synthetic data + verification

`data/synthetic-events.csv` — 243 fictional events (TEST-NET IPs 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24; `example` domains; invented users/hosts) engineered so every query's threshold fires, plus benign controls (heartbeat, expected CDN lookups).

Splunk isn't available in this repo's environment, so `scripts/check_synthetic.py` re-implements each query's logic in Python and asserts it fires on the dataset, and sanity-checks the SPL files (balanced quotes/parens, `index=` present, no placeholders). Real run (19 Dec 2026): **11/11 PASS** — e.g. brute-force bucket peaks at 86 failures/10m, DNS at 60 queries/10m with 54-char avg labels, top synthetic event scores 100 under the console formula.

```bash
python3 scripts/check_synthetic.py
```

To try in real Splunk: ingest the CSV (`index=soc sourcetype=soc_events` for #10; map other sourcetypes per query header), set the time range to cover 2026-12-19, and run each `.spl` file's search (strip the `|` comment lines or keep them — Splunk treats leading `|` lines as commands, so remove comment lines first).
