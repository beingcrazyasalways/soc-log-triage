# SOC Log Triage Console — "The Watchtower"

**Workshop No. 9 · The Builder's Atlas** — a front-end simulation of a Security Operations Centre (SOC) analyst's triage shift, built by Suryansh Thakur.

## What it is

Security events stream into a queue. Each one is scored with a transparent rule set and classified **Critical / High / Medium / Low / Info**. You work the queue like an L1 analyst: filter by severity, status or event type, search by host/IP/account, open an alert to read *what happened / likely cause / recommended action*, then **acknowledge, escalate or close** it. A simulation mode streams fresh events every few seconds; stats track open alerts, critical count, closures and average time-to-close.

**Honesty note:** every host, IP, account and alert in this demo is fictional sample data generated in the browser. There is no live SIEM, no real logs, and no backend. It demonstrates triage *workflow and judgement* — log analysis, prioritisation, escalation — the skills behind my B.Tech in Computer Science (Cyber Security) and Google Cybersecurity Professional Certificate. It does not claim hands-on experience with any specific SIEM product.

## How severity scoring works

- Base score per event type (data exfiltration 55, privilege escalation 50, malware 45, brute force 40, suspicious process 35, DNS anomaly 30, port scan 25, policy violation 20, failed logins 15, heartbeat 0)
- Modifiers: **+20** action succeeded · **+15** at 50+ occurrences (**+10** at 10+) · **+15** critical asset · **+10** known-bad IP · **−10** expected/allow-listed
- Bands: **Critical ≥70 · High ≥50 · Medium ≥30 · Low ≥10 · Info <10**

Every alert shows its full scoring breakdown — no black box.

## Triage workflow

`New → Acknowledged → Escalated → Closed`, with reopen from Closed. Invalid moves are blocked by the state machine (e.g. you can't close a brand-new alert without acknowledging it first). Assignments and triage states persist in `localStorage`.

## Tech

Vanilla HTML/CSS/JS, no build step, no trackers, no network calls. Dual Midnight/Daylight Atlas themes, responsive from phones to TV-sized screens, keyboard accessible, `prefers-reduced-motion` respected. All dynamic text is HTML-escaped before rendering.

Part of [The Builder's Atlas](https://beingcrazyasalways.github.io/Suryansh-Portfolio/#projects) — Suryansh Thakur's playable portfolio.

## Languages / 言語

This demo is available in English and Japanese. Use the EN / 日本語 switcher in the top strip, or open it with `?lang=ja` (Japanese) / `?lang=en` (English); the choice is remembered in your browser. Severity and status labels, event types, scoring reasons, playbooks (what happened / likely cause / recommended action), filters, stats and simulation announcements follow the selected language, while canonical severity/status/type IDs stay English internally. Search matches localized labels as well as canonical IDs, hosts and IPs. All data is fictional simulation data.

このデモは英語と日本語で利用できます。上部の EN／日本語 スイッチャーを使うか、`?lang=ja`（日本語）／`?lang=en`（英語）で開いてください。選択はブラウザに記憶されます。重要度とステータスのラベル、イベントタイプ、スコアリング理由、プレイブック（何が起きたか／考えられる原因／推奨される対応）、フィルター、統計、シミュレーション通知は選択した言語に従い、内部の重要度／ステータス／タイプIDは英語のままです。検索はローカライズされたラベルに加え、ID、ホスト、IPにも一致します。データはすべて架空のシミュレーションデータです。
