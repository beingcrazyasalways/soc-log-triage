'use strict';
/* SOC Log Triage Console — The Watchtower (Workshop No. 9)
   Front-end simulation. All events, hosts and IPs are fictional.
   Pure logic (scoring, state machine, filtering, stats) is exported
   for Node tests; DOM code only runs in the browser. */

/* ---------- Pure logic ---------- */

var TYPE_BASE = {
  data_exfiltration: 55,
  priv_escalation: 50,
  malware_alert: 45,
  brute_force: 40,
  suspicious_process: 35,
  dns_anomaly: 30,
  port_scan: 25,
  policy_violation: 20,
  failed_login: 15,
  heartbeat: 0
};

var TYPE_LABEL = {
  data_exfiltration: 'Data exfiltration attempt',
  priv_escalation: 'Privilege escalation attempt',
  malware_alert: 'Malware alert',
  brute_force: 'Brute-force login burst',
  suspicious_process: 'Suspicious process',
  dns_anomaly: 'DNS anomaly',
  port_scan: 'Port scan',
  policy_violation: 'Policy violation',
  failed_login: 'Failed logins',
  heartbeat: 'Agent heartbeat'
};

var SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'];

/* Japanese display labels (canonical IDs above stay English/stable).
   Search matches these localized labels as well as canonical IDs. */
var TYPE_LABEL_JA = {
  data_exfiltration: 'データ窃取の試み',
  priv_escalation: '権限昇格の試み',
  malware_alert: 'マルウェアアラート',
  brute_force: 'ブルートフォースログインの集中発生',
  suspicious_process: '不審なプロセス',
  dns_anomaly: 'DNS異常',
  port_scan: 'ポートスキャン',
  policy_violation: 'ポリシー違反',
  failed_login: 'ログイン失敗',
  heartbeat: 'エージェントのハートビート'
};
var SEVERITY_LABEL_JA = { Critical: '緊急', High: '高', Medium: '中', Low: '低', Info: '情報' };
var STATUS_LABEL_JA = { New: '新規', Acknowledged: '確認済み', Escalated: 'エスカレーション済み', Closed: 'クローズ済み' };
var TITLE_JA = {
  'EVT-1001': 'データベースサーバーでサービスアカウントがローカル管理者に追加',
  'EVT-1002': '6分間に86回のVPNログイン失敗',
  'EVT-1003': '経理ワークステーションでトロイの木馬を隔離',
  'EVT-1004': '10分間に142件の長いサブドメインDNSクエリ',
  'EVT-1005': '340ポートへの外部スキャン',
  'EVT-1006': '4回のログイン失敗の後に成功',
  'EVT-1007': '出口で2.1GBの送信転送を制限',
  'EVT-1008': 'WordがエンコードされたコマンドでPowerShellを起動',
  'EVT-1009': 'USB大容量ストレージデバイスをマウント',
  'EVT-1010': 'スケジュールされた脆弱性スキャン（承認済み時間帯）',
  'EVT-1011': 'ランサムウェアのようなファイル名変更をブロック',
  'EVT-1012': 'メールサーバーで27回の管理者ログイン失敗',
  'EVT-1013': '容量ルールでフラグされたCDNルックアップ',
  'EVT-1014': 'センサーのハートビート正常',
  'EVT-1015': '標準ユーザーへのUAC昇格を拒否',
  'EVT-1016': 'WordPress管理者ログインの集中発生をブロック',
  'EVT-1017': '未承認のリモートアクセスツールをインストール',
  'EVT-1018': 'デプロイメントスクリプトがシェルを起動（想定内）'
};
var SIM_TITLE_JA = ['ワークステーションでのログイン失敗', '外部ソースからのポートプローブ', '不審な添付ファイルを隔離', '異常なDNSクエリ量', 'リモートアクセスへのログイン集中', 'オフィスアプリがシェルを起動', '変更時間外の昇格試行', 'センサーのハートビート正常', '財務共有への時間外アクセス'];

function severityScore(ev) {
  var score = TYPE_BASE[ev.type] || 0;
  var reasons = [{ code: 'base', type: ev.type, label: (TYPE_LABEL[ev.type] || ev.type) + ' base', points: score }];
  if (ev.success) { score += 20; reasons.push({ code: 'success', label: 'Action succeeded', points: 20 }); }
  if (ev.count >= 50) { score += 15; reasons.push({ code: 'occ50', count: ev.count, label: ev.count + ' occurrences (50+)', points: 15 }); }
  else if (ev.count >= 10) { score += 10; reasons.push({ code: 'occ10', count: ev.count, label: ev.count + ' occurrences (10+)', points: 10 }); }
  if (ev.asset === 'critical') { score += 15; reasons.push({ code: 'criticalAsset', label: 'Critical asset', points: 15 }); }
  if (ev.knownBad) { score += 10; reasons.push({ code: 'knownBad', label: 'Known-bad source IP', points: 10 }); }
  if (ev.expected) { score -= 10; reasons.push({ code: 'expected', label: 'Expected / allow-listed activity', points: -10 }); }
  return { score: Math.max(score, 0), reasons: reasons };
}

function classifySeverity(ev) {
  var s = severityScore(ev).score;
  if (s >= 70) return 'Critical';
  if (s >= 50) return 'High';
  if (s >= 30) return 'Medium';
  if (s >= 10) return 'Low';
  return 'Info';
}

/* Triage state machine: New -> Acknowledged -> Escalated -> Closed,
   with reopen from Closed back to Acknowledged. */
var TRANSITIONS = {
  New: ['Acknowledged', 'Escalated'],
  Acknowledged: ['Escalated', 'Closed'],
  Escalated: ['Closed'],
  Closed: ['Acknowledged']
};

function canTransition(from, to) {
  return (TRANSITIONS[from] || []).indexOf(to) !== -1;
}

function applyTransition(currentStatus, targetStatus) {
  if (!canTransition(currentStatus, targetStatus)) {
    return { ok: false, status: currentStatus, error: 'Cannot move from ' + currentStatus + ' to ' + targetStatus };
  }
  return { ok: true, status: targetStatus };
}

function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function filterEvents(events, triage, filters) {
  var q = (filters.search || '').trim().toLowerCase();
  return events.filter(function (ev) {
    var st = (triage[ev.id] && triage[ev.id].status) || 'New';
    if (filters.severity && filters.severity !== 'all' && classifySeverity(ev) !== filters.severity) return false;
    if (filters.status && filters.status !== 'all' && st !== filters.status) return false;
    if (filters.type && filters.type !== 'all' && ev.type !== filters.type) return false;
    if (q) {
      var sevId = classifySeverity(ev);
      var jaTitle = TITLE_JA[ev.id] || (typeof ev.simIndex === 'number' ? SIM_TITLE_JA[ev.simIndex] : '') || '';
      var hay = [ev.id, ev.host, ev.ip, ev.user, ev.type, TYPE_LABEL[ev.type] || ev.type, TYPE_LABEL_JA[ev.type] || '',
        sevId, SEVERITY_LABEL_JA[sevId] || '', st, STATUS_LABEL_JA[st] || '', ev.title, jaTitle].join(' ').toLowerCase();
      if (hay.indexOf(q) === -1) return false;
    }
    return true;
  });
}

function computeStats(events, triage) {
  var open = 0, criticalOpen = 0, closed = 0, closeMinutes = [];
  var bySeverity = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
  events.forEach(function (ev) {
    var t = triage[ev.id] || {};
    var st = t.status || 'New';
    bySeverity[classifySeverity(ev)]++;
    if (st === 'Closed') {
      closed++;
      if (typeof t.closeMins === 'number') closeMinutes.push(t.closeMins);
    } else {
      open++;
      if (classifySeverity(ev) === 'Critical') criticalOpen++;
    }
  });
  var mttr = closeMinutes.length
    ? Math.round(closeMinutes.reduce(function (a, b) { return a + b; }, 0) / closeMinutes.length)
    : null;
  return { open: open, criticalOpen: criticalOpen, closed: closed, mttr: mttr, bySeverity: bySeverity, total: events.length };
}

/* ---------- Fictional data ---------- */

var PLAYBOOK = {
  data_exfiltration: {
    what: 'A large outbound transfer to an external address was flagged mid-stream and throttled by the egress monitor.',
    cause: 'Could be a compromised account staging data out, or a misconfigured backup job pointing at the wrong destination.',
    action: 'Escalate to L2/IR immediately. Preserve the host for forensics, note the destination and byte count, and do not close until IR confirms whether data left the network.'
  },
  priv_escalation: {
    what: 'An account attempted to gain elevated privileges outside the approved change window.',
    cause: 'Credential misuse, a vulnerable service account, or an admin doing undocumented work. Success flags make this urgent.',
    action: 'Acknowledge and verify with the account owner. If unconfirmed, escalate, force a password reset, and review the host\'s recent logons.'
  },
  malware_alert: {
    what: 'Endpoint protection detected and quarantined a malicious file or process.',
    cause: 'Phishing attachment, drive-by download, or removable media. Quarantine success lowers — but does not remove — the risk.',
    action: 'Confirm quarantine held, check for sibling files and persistence, then close with notes or escalate if execution succeeded.'
  },
  brute_force: {
    what: 'A burst of rapid failed logins against one account from a single source.',
    cause: 'Password spraying or credential stuffing. Check whether any attempt succeeded — that changes everything.',
    action: 'Block/throttle the source, verify no successful logon followed, and prompt the user for MFA confirmation.'
  },
  suspicious_process: {
    what: 'An unusual process tree was observed (e.g. an office app spawning a shell).',
    cause: 'Macro malware, LOLBin abuse, or a legitimate admin script. Parent process and command line decide.',
    action: 'Inspect the command line and signer. Escalate if unsigned or network-connected; close with notes if a known admin tool.'
  },
  dns_anomaly: {
    what: 'DNS queries look abnormal — high volume, rare TLDs, or long encoded subdomains.',
    cause: 'Possible DNS tunnelling or DGA malware; can also be a noisy browser extension or CDN behaviour.',
    action: 'Check query entropy and destination reputation. Escalate tunnelling patterns; document and close known-benign noise.'
  },
  port_scan: {
    what: 'One source probed many ports/hosts in a short window.',
    cause: 'Reconnaissance before an attack, or an authorised vulnerability scanner running off-schedule.',
    action: 'Confirm whether the source is the approved scanner. If not, watch the targets for follow-on logins and escalate if probing continues.'
  },
  policy_violation: {
    what: 'Activity breached a written policy (e.g. unauthorised software, USB storage, off-hours access).',
    cause: 'Usually human: convenience shortcuts, forgotten approvals, or a new joiner who missed training.',
    action: 'Acknowledge, notify the user/manager per policy, and close once the behaviour stops. Escalate repeat offenders.'
  },
  failed_login: {
    what: 'A small number of failed sign-in attempts on one account.',
    cause: 'Most often a forgotten password or a stale saved credential on a phone. Volume is what turns this serious.',
    action: 'Monitor. Close if the user signs in successfully and confirms; watch for a rising count that becomes a brute-force pattern.'
  },
  heartbeat: {
    what: 'Routine agent check-in confirming the sensor is alive and reporting.',
    cause: 'Normal operations. A missing heartbeat would matter; a present one is just proof of coverage.',
    action: 'No action. Close as informational.'
  }
};

var SEED_EVENTS = [
  { id: 'EVT-1001', minsAgo: 4, type: 'priv_escalation', host: 'SRV-DB-01', ip: '10.4.2.18', user: 'svc_backup', count: 3, asset: 'critical', success: true, knownBad: false, expected: false, title: 'Service account added to local admins on database server', log: '4624/4672 special logon; account svc_backup granted SeDebugPrivilege outside change window' },
  { id: 'EVT-1002', minsAgo: 9, type: 'brute_force', host: 'VPN-GW-02', ip: '203.0.113.44', user: 'r.sharma', count: 86, asset: 'critical', success: false, knownBad: true, expected: false, title: '86 failed VPN logins in 6 minutes', log: 'IKE auth failures x86 from 203.0.113.44; no success recorded' },
  { id: 'EVT-1003', minsAgo: 15, type: 'malware_alert', host: 'WS-104', ip: '10.4.7.104', user: 'a.verma', count: 1, asset: 'normal', success: false, knownBad: false, expected: false, title: 'Trojan quarantined on finance workstation', log: 'EDR: Trojan.GenericKD quarantined at C:\\Users\\a.verma\\Downloads\\invoice_8821.exe' },
  { id: 'EVT-1004', minsAgo: 22, type: 'dns_anomaly', host: 'WS-217', ip: '10.4.7.217', user: 'k.singh', count: 142, asset: 'normal', success: false, knownBad: false, expected: false, title: '142 long-subdomain DNS queries in 10 minutes', log: 'TXT queries to *.sync-metrics.example with 60+ char labels; high entropy' },
  { id: 'EVT-1005', minsAgo: 31, type: 'port_scan', host: 'FW-EDGE-01', ip: '198.51.100.23', user: '—', count: 340, asset: 'critical', success: false, knownBad: true, expected: false, title: 'External scan across 340 ports', log: 'SYN sweep 198.51.100.23 -> 12 hosts, ports 21-3389 sampled' },
  { id: 'EVT-1006', minsAgo: 38, type: 'failed_login', host: 'WS-089', ip: '10.4.7.89', user: 'm.iyer', count: 4, asset: 'normal', success: false, knownBad: false, expected: false, title: '4 failed sign-ins, then success', log: '4625 x4 followed by 4624 success; same workstation' },
  { id: 'EVT-1007', minsAgo: 47, type: 'data_exfiltration', host: 'SRV-FILE-03', ip: '192.0.2.77', user: 'temp_contractor', count: 1, asset: 'critical', success: true, knownBad: true, expected: false, title: '2.1 GB outbound transfer throttled at egress', log: 'HTTPS PUT 2.1GB to 192.0.2.77 from SRV-FILE-03; DLP throttle applied at 1.4GB' },
  { id: 'EVT-1008', minsAgo: 55, type: 'suspicious_process', host: 'WS-156', ip: '10.4.7.156', user: 'j.patel', count: 1, asset: 'normal', success: true, knownBad: false, expected: false, title: 'Word spawned PowerShell with encoded command', log: 'WINWORD.EXE -> powershell -enc <base64>; unsigned child process' },
  { id: 'EVT-1009', minsAgo: 63, type: 'policy_violation', host: 'WS-063', ip: '10.4.7.63', user: 'n.gupta', count: 1, asset: 'normal', success: true, knownBad: false, expected: false, title: 'USB mass-storage device mounted', log: 'Removable storage policy: device Kingston DataTraveler mounted on WS-063' },
  { id: 'EVT-1010', minsAgo: 74, type: 'port_scan', host: 'SRV-WEB-02', ip: '10.4.1.50', user: 'scanner_svc', count: 512, asset: 'normal', success: false, knownBad: false, expected: true, title: 'Scheduled vulnerability scan (approved window)', log: 'Authenticated scan from 10.4.1.50; matches approved scanner inventory' },
  { id: 'EVT-1011', minsAgo: 88, type: 'malware_alert', host: 'WS-301', ip: '10.4.7.201', user: 'p.nair', count: 2, asset: 'normal', success: true, knownBad: false, expected: false, title: 'Ransomware-like file renaming blocked', log: 'EDR blocked mass rename of .docx files; process terminated, 3 files affected' },
  { id: 'EVT-1012', minsAgo: 96, type: 'failed_login', host: 'MAIL-01', ip: '203.0.113.9', user: 'admin', count: 27, asset: 'critical', success: false, knownBad: false, expected: false, title: '27 failed admin logins on mail server', log: 'IMAP auth failures x27 for account admin from 203.0.113.9' },
  { id: 'EVT-1013', minsAgo: 110, type: 'dns_anomaly', host: 'WS-118', ip: '10.4.7.118', user: 's.khan', count: 18, asset: 'normal', success: false, knownBad: false, expected: true, title: 'CDN lookups flagged by volume rule', log: 'Queries to *.cdn-media.example; matches known streaming CDN pattern' },
  { id: 'EVT-1014', minsAgo: 125, type: 'heartbeat', host: 'WS-104', ip: '10.4.7.104', user: '—', count: 1, asset: 'normal', success: false, knownBad: false, expected: true, title: 'Sensor heartbeat OK', log: 'Agent v4.2 check-in; policy current; last scan clean' },
  { id: 'EVT-1015', minsAgo: 140, type: 'priv_escalation', host: 'WS-240', ip: '10.4.7.240', user: 'd.mehta', count: 1, asset: 'normal', success: false, knownBad: false, expected: false, title: 'UAC elevation denied for standard user', log: 'Elevation request denied by policy; user d.mehta, process setup_helper.exe' },
  { id: 'EVT-1016', minsAgo: 158, type: 'brute_force', host: 'SRV-WEB-02', ip: '198.51.100.140', user: 'wp-admin', count: 64, asset: 'normal', success: false, knownBad: true, expected: false, title: 'WordPress admin login burst blocked', log: 'POST /wp-login.php x64 from 198.51.100.140; rate-limit engaged' },
  { id: 'EVT-1017', minsAgo: 180, type: 'policy_violation', host: 'WS-077', ip: '10.4.7.77', user: 'v.rao', count: 1, asset: 'normal', success: true, knownBad: false, expected: false, title: 'Unapproved remote-access tool installed', log: 'AnyDesk-class tool installed outside software catalogue on WS-077' },
  { id: 'EVT-1018', minsAgo: 205, type: 'suspicious_process', host: 'SRV-APP-04', ip: '10.4.3.44', user: 'svc_deploy', count: 5, asset: 'critical', success: false, knownBad: false, expected: true, title: 'Deployment script spawned shell (expected)', log: 'svc_deploy ran approved release script; signed, matches change CHG-2214' }
];

var SEED_TRIAGE = {
  'EVT-1010': { status: 'Closed', assignee: 'You (L1)', closeMins: 12 },
  'EVT-1014': { status: 'Closed', assignee: 'You (L1)', closeMins: 2 },
  'EVT-1006': { status: 'Closed', assignee: 'You (L1)', closeMins: 9 },
  'EVT-1003': { status: 'Acknowledged', assignee: 'You (L1)' },
  'EVT-1005': { status: 'Escalated', assignee: 'L2 — Priya' }
};

var ANALYSTS = ['Unassigned', 'You (L1)', 'L2 — Priya', 'L2 — Arjun', 'IR Team'];

var SIM_POOL = [
  { type: 'failed_login', title: 'Failed sign-ins on workstation', hosts: ['WS-112', 'WS-198', 'WS-264'], users: ['t.bose', 'h.kaur', 'r.sharma'], counts: [3, 6, 9], asset: 'normal', success: false },
  { type: 'port_scan', title: 'Port probe from external source', hosts: ['FW-EDGE-01', 'SRV-WEB-02'], users: ['—'], counts: [48, 120, 260], asset: 'critical', success: false, knownBad: true },
  { type: 'malware_alert', title: 'Suspicious attachment quarantined', hosts: ['WS-141', 'WS-077', 'WS-305'], users: ['n.gupta', 'v.rao', 'a.verma'], counts: [1], asset: 'normal', success: false },
  { type: 'dns_anomaly', title: 'Unusual DNS query volume', hosts: ['WS-176', 'WS-221'], users: ['k.singh', 's.khan'], counts: [35, 80, 160], asset: 'normal', success: false },
  { type: 'brute_force', title: 'Login burst against remote access', hosts: ['VPN-GW-02', 'MAIL-01'], users: ['admin', 'm.iyer'], counts: [40, 95], asset: 'critical', success: false, knownBad: true },
  { type: 'suspicious_process', title: 'Office app spawned a shell', hosts: ['WS-156', 'WS-089'], users: ['j.patel', 'p.nair'], counts: [1, 2], asset: 'normal', success: true },
  { type: 'priv_escalation', title: 'Elevation attempt outside change window', hosts: ['SRV-APP-04', 'WS-240'], users: ['svc_backup', 'd.mehta'], counts: [1, 2], asset: 'critical', success: false },
  { type: 'heartbeat', title: 'Sensor heartbeat OK', hosts: ['WS-104', 'WS-118', 'SRV-FILE-03'], users: ['—'], counts: [1], asset: 'normal', success: false, expected: true },
  { type: 'policy_violation', title: 'Off-hours access to finance share', hosts: ['SRV-FILE-03'], users: ['temp_contractor'], counts: [1], asset: 'critical', success: true }
];

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    severityScore: severityScore,
    classifySeverity: classifySeverity,
    canTransition: canTransition,
    applyTransition: applyTransition,
    escapeHtml: escapeHtml,
    filterEvents: filterEvents,
    computeStats: computeStats,
    SEED_EVENTS: SEED_EVENTS,
    SEED_TRIAGE: SEED_TRIAGE,
    TYPE_LABEL: TYPE_LABEL,
    TYPE_LABEL_JA: TYPE_LABEL_JA,
    SEVERITY_LABEL_JA: SEVERITY_LABEL_JA,
    STATUS_LABEL_JA: STATUS_LABEL_JA,
    PLAYBOOK: PLAYBOOK,
    SIM_POOL: SIM_POOL
  };
}

/* ---------- Browser app ---------- */

if (typeof document !== 'undefined') {
  (function () {
    var LS_TRIAGE = 'soc-triage-v1';
    var LS_SIM = 'soc-sim-events-v1';

    function load(key, fallback) {
      try { var v = localStorage.getItem(key); return v ? JSON.parse(v) : fallback; } catch (e) { return fallback; }
    }
    function save(key, val) { try { localStorage.setItem(key, JSON.stringify(val)); } catch (e) {} }

    var simEvents = load(LS_SIM, []);
    var events = simEvents.concat(SEED_EVENTS);
    var triage = load(LS_TRIAGE, null);
    if (!triage) { triage = JSON.parse(JSON.stringify(SEED_TRIAGE)); save(LS_TRIAGE, triage); }

    var filters = { severity: 'all', status: 'all', type: 'all', search: '' };
    var selectedId = null;
    var simTimer = null;
    var simSeq = 2000 + simEvents.length;

    function t(key, vars) {
      if (window.AtlasI18n) return window.AtlasI18n.t(key, vars);
      var out = key;
      if (vars) out = out.replace(/\{(\w+)\}/g, function (m, n) { return vars[n] !== undefined ? String(vars[n]) : m; });
      return out;
    }
    function typeLabel(type) {
      var map = {
        data_exfiltration: t('type.data_exfiltration'), priv_escalation: t('type.priv_escalation'),
        malware_alert: t('type.malware_alert'), brute_force: t('type.brute_force'),
        suspicious_process: t('type.suspicious_process'), dns_anomaly: t('type.dns_anomaly'),
        port_scan: t('type.port_scan'), policy_violation: t('type.policy_violation'),
        failed_login: t('type.failed_login'), heartbeat: t('type.heartbeat')
      };
      return map[type] || TYPE_LABEL[type] || type;
    }
    function sevLabel(sev) {
      var map = { Critical: t('sev.critical'), High: t('sev.high'), Medium: t('sev.medium'), Low: t('sev.low'), Info: t('sev.info') };
      return map[sev] || sev;
    }
    function statusLabel(st) {
      var map = { New: t('status.new'), Acknowledged: t('status.acknowledged'), Escalated: t('status.escalated'), Closed: t('status.closed') };
      return map[st] || st;
    }
    function analystLabel(a) {
      var map = { 'Unassigned': t('analyst.unassigned'), 'You (L1)': t('analyst.you'), 'L2 — Priya': t('analyst.priya'), 'L2 — Arjun': t('analyst.arjun'), 'IR Team': t('analyst.ir') };
      return map[a] || a;
    }
    function titleLabel(ev) {
      var evtKeys = {
        'EVT-1001': 'evt.EVT-1001', 'EVT-1002': 'evt.EVT-1002', 'EVT-1003': 'evt.EVT-1003', 'EVT-1004': 'evt.EVT-1004',
        'EVT-1005': 'evt.EVT-1005', 'EVT-1006': 'evt.EVT-1006', 'EVT-1007': 'evt.EVT-1007', 'EVT-1008': 'evt.EVT-1008',
        'EVT-1009': 'evt.EVT-1009', 'EVT-1010': 'evt.EVT-1010', 'EVT-1011': 'evt.EVT-1011', 'EVT-1012': 'evt.EVT-1012',
        'EVT-1013': 'evt.EVT-1013', 'EVT-1014': 'evt.EVT-1014', 'EVT-1015': 'evt.EVT-1015', 'EVT-1016': 'evt.EVT-1016',
        'EVT-1017': 'evt.EVT-1017', 'EVT-1018': 'evt.EVT-1018'
      };
      if (evtKeys[ev.id]) return t(evtKeys[ev.id]);
      var simKeys = ['sim.0', 'sim.1', 'sim.2', 'sim.3', 'sim.4', 'sim.5', 'sim.6', 'sim.7', 'sim.8'];
      if (typeof ev.simIndex === 'number' && simKeys[ev.simIndex]) return t(simKeys[ev.simIndex]);
      return ev.title;
    }
    function playbookText(type) {
      var map = {
        data_exfiltration: [t('playbook.data_exfiltration.what'), t('playbook.data_exfiltration.cause'), t('playbook.data_exfiltration.action')],
        priv_escalation: [t('playbook.priv_escalation.what'), t('playbook.priv_escalation.cause'), t('playbook.priv_escalation.action')],
        malware_alert: [t('playbook.malware_alert.what'), t('playbook.malware_alert.cause'), t('playbook.malware_alert.action')],
        brute_force: [t('playbook.brute_force.what'), t('playbook.brute_force.cause'), t('playbook.brute_force.action')],
        suspicious_process: [t('playbook.suspicious_process.what'), t('playbook.suspicious_process.cause'), t('playbook.suspicious_process.action')],
        dns_anomaly: [t('playbook.dns_anomaly.what'), t('playbook.dns_anomaly.cause'), t('playbook.dns_anomaly.action')],
        port_scan: [t('playbook.port_scan.what'), t('playbook.port_scan.cause'), t('playbook.port_scan.action')],
        policy_violation: [t('playbook.policy_violation.what'), t('playbook.policy_violation.cause'), t('playbook.policy_violation.action')],
        failed_login: [t('playbook.failed_login.what'), t('playbook.failed_login.cause'), t('playbook.failed_login.action')],
        heartbeat: [t('playbook.heartbeat.what'), t('playbook.heartbeat.cause'), t('playbook.heartbeat.action')]
      };
      var parts = map[type];
      if (parts && window.AtlasI18n) return { what: parts[0], cause: parts[1], action: parts[2] };
      return PLAYBOOK[type] || { what: '—', cause: '—', action: '—' };
    }
    function reasonLabel(r) {
      if (!window.AtlasI18n) return r.label;
      if (r.code === 'base') return t('score.base', { type: typeLabel(r.type) });
      if (r.code === 'success') return t('score.success');
      if (r.code === 'occ50') return t('score.occ50', { n: r.count });
      if (r.code === 'occ10') return t('score.occ10', { n: r.count });
      if (r.code === 'criticalAsset') return t('score.criticalAsset');
      if (r.code === 'knownBad') return t('score.knownBad');
      if (r.code === 'expected') return t('score.expected');
      return r.label;
    }
    var simOn = false;
    var $ = function (id) { return document.getElementById(id); };
    var queueList = $('queueList'), queueEmpty = $('queueEmpty'), queueCount = $('queueCount');
    var detailBody = $('detailBody'), sevChart = $('sevChart'), liveRegion = $('liveRegion');

    function relTime(ev) {
      var m = ev.minsAgo;
      if (m < 1) return t('rel.justNow');
      if (m < 60) return t('rel.min', { m: m });
      return t('rel.hour', { h: Math.floor(m / 60), m: m % 60 });
    }

    function statusOf(ev) { return (triage[ev.id] && triage[ev.id].status) || 'New'; }
    function assigneeOf(ev) { return (triage[ev.id] && triage[ev.id].assignee) || 'Unassigned'; }

    function renderStats() {
      var s = computeStats(events, triage);
      $('statOpen').textContent = s.open;
      $('statCritical').textContent = s.criticalOpen;
      $('statClosed').textContent = s.closed;
      $('statMttr').textContent = s.mttr === null ? '—' : t('mttr.value', { n: s.mttr });
      var max = Math.max.apply(null, SEVERITIES.map(function (k) { return s.bySeverity[k]; }).concat([1]));
      sevChart.innerHTML = SEVERITIES.map(function (sev) {
        var n = s.bySeverity[sev];
        return '<div class="sev-row"><span class="sev-name">' + escapeHtml(sevLabel(sev)) + '</span>' +
          '<span class="sev-bar sev-' + sev.toLowerCase() + '" style="width:' + Math.round((n / max) * 100) + '%"></span>' +
          '<span class="sev-count">' + n + '</span></div>';
      }).join('');
      sevChart.setAttribute('aria-label', t('chart.aria', { list: SEVERITIES.map(function (k) { return sevLabel(k) + ' ' + s.bySeverity[k]; }).join(', ') }));
    }

    function renderSevFilters() {
      var wrap = $('sevFilters');
      var opts = ['all'].concat(SEVERITIES);
      wrap.innerHTML = opts.map(function (sev) {
        var label = sev === 'all' ? t('sev.all') : sevLabel(sev);
        var active = filters.severity === sev ? ' active' : '';
        return '<button type="button" class="sev-chip sev-chip-' + sev.toLowerCase() + active + '" data-sev="' + sev + '" aria-pressed="' + (filters.severity === sev) + '">' + escapeHtml(label) + '</button>';
      }).join('');
      Array.prototype.forEach.call(wrap.querySelectorAll('.sev-chip'), function (btn) {
        btn.addEventListener('click', function () { filters.severity = btn.getAttribute('data-sev'); renderSevFilters(); renderQueue(); });
      });
    }

    function renderQueue() {
      var visible = filterEvents(events, triage, filters);
      queueCount.textContent = t('queue.count', { n: visible.length, total: events.length });
      queueEmpty.hidden = visible.length !== 0;
      queueList.innerHTML = visible.map(function (ev) {
        var sev = classifySeverity(ev);
        var st = statusOf(ev);
        var sel = ev.id === selectedId ? ' selected' : '';
        return '<li><button type="button" class="alert-card' + sel + '" data-id="' + escapeHtml(ev.id) + '" aria-label="' + escapeHtml(t('alert.aria', { id: ev.id, sev: sevLabel(sev), title: titleLabel(ev), status: statusLabel(st) })) + '">' +
          '<span class="alert-top"><span class="sev-tag sev-' + sev.toLowerCase() + '">' + escapeHtml(sevLabel(sev)) + '</span>' +
          '<span class="alert-id">' + escapeHtml(ev.id) + '</span>' +
          '<span class="alert-time">' + escapeHtml(relTime(ev)) + '</span></span>' +
          '<span class="alert-title">' + escapeHtml(titleLabel(ev)) + '</span>' +
          '<span class="alert-meta">' + escapeHtml(ev.host) + ' · ' + escapeHtml(ev.ip) + ' · ' + escapeHtml(ev.user) + '</span>' +
          '<span class="alert-foot"><span class="status-tag status-' + st.toLowerCase() + '">' + escapeHtml(statusLabel(st)) + '</span>' +
          '<span class="alert-assignee">' + escapeHtml(analystLabel(assigneeOf(ev))) + '</span></span>' +
          '</button></li>';
      }).join('');
      Array.prototype.forEach.call(queueList.querySelectorAll('.alert-card'), function (btn) {
        btn.addEventListener('click', function () { selectEvent(btn.getAttribute('data-id')); });
      });
    }

    function actionButtons(ev) {
      var st = statusOf(ev);
      var defs = [
        { target: 'Acknowledged', label: st === 'Closed' ? t('action.reopen') : t('action.acknowledge') },
        { target: 'Escalated', label: t('action.escalate') },
        { target: 'Closed', label: t('action.close') }
      ];
      return defs.map(function (d) {
        var ok = canTransition(st, d.target);
        return '<button type="button" class="btn action-btn" data-target="' + d.target + '"' + (ok ? '' : ' disabled title="' + escapeHtml(t('action.unavailable', { status: statusLabel(st) })) + '"') + '>' + escapeHtml(d.label) + '</button>';
      }).join('');
    }

    function renderDetail() {
      var ev = events.filter(function (e) { return e.id === selectedId; })[0];
      if (!ev) return;
      var sev = classifySeverity(ev);
      var scored = severityScore(ev);
      var pb = playbookText(ev.type);
      var st = statusOf(ev);
      var breakdown = scored.reasons.map(function (r) {
        return '<li><span>' + escapeHtml(reasonLabel(r)) + '</span><strong>' + (r.points > 0 ? '+' : '') + r.points + '</strong></li>';
      }).join('');
      var analystOpts = ANALYSTS.map(function (a) {
        return '<option value="' + escapeHtml(a) + '"' + (assigneeOf(ev) === a ? ' selected' : '') + '>' + escapeHtml(analystLabel(a)) + '</option>';
      }).join('');
      detailBody.innerHTML =
        '<div class="detail-head"><span class="sev-tag sev-' + sev.toLowerCase() + '">' + escapeHtml(t('detail.sevScore', { sev: sevLabel(sev), n: scored.score })) + '</span>' +
        '<span class="status-tag status-' + st.toLowerCase() + '">' + escapeHtml(statusLabel(st)) + '</span></div>' +
        '<h3 class="detail-title">' + escapeHtml(titleLabel(ev)) + '</h3>' +
        '<p class="detail-id">' + escapeHtml(ev.id) + ' · ' + escapeHtml(typeLabel(ev.type)) + ' · ' + escapeHtml(relTime(ev)) + '</p>' +
        '<dl class="indicators">' +
        '<div><dt>' + escapeHtml(t('detail.host')) + '</dt><dd>' + escapeHtml(ev.host) + (ev.asset === 'critical' ? escapeHtml(t('detail.criticalAssetSuffix')) : '') + '</dd></div>' +
        '<div><dt>' + escapeHtml(t('detail.sourceIp')) + '</dt><dd>' + escapeHtml(ev.ip) + (ev.knownBad ? escapeHtml(t('detail.knownBadSuffix')) : '') + '</dd></div>' +
        '<div><dt>' + escapeHtml(t('detail.account')) + '</dt><dd>' + escapeHtml(ev.user) + '</dd></div>' +
        '<div><dt>' + escapeHtml(t('detail.occurrences')) + '</dt><dd>' + ev.count + '</dd></div>' +
        '<div><dt>' + escapeHtml(t('detail.outcome')) + '</dt><dd>' + escapeHtml(ev.success ? t('detail.outcomeSuccess') : t('detail.outcomeBlocked')) + '</dd></div>' +
        '</dl>' +
        '<p class="log-line"><span>' + escapeHtml(t('detail.rawLog')) + '</span><code>' + escapeHtml(ev.log) + '</code></p>' +
        '<h4>' + escapeHtml(t('detail.what')) + '</h4><p>' + escapeHtml(pb.what) + '</p>' +
        '<h4>' + escapeHtml(t('detail.cause')) + '</h4><p>' + escapeHtml(pb.cause) + '</p>' +
        '<h4>' + escapeHtml(t('detail.action')) + '</h4><p>' + escapeHtml(pb.action) + '</p>' +
        '<h4>' + escapeHtml(t('detail.breakdown')) + '</h4><ul class="breakdown">' + breakdown + '<li class="breakdown-total"><span>' + escapeHtml(t('detail.total')) + '</span><strong>' + scored.score + ' → ' + escapeHtml(sevLabel(sev)) + '</strong></li></ul>' +
        '<div class="triage-actions"><label class="field"><span>' + escapeHtml(t('detail.assignTo')) + '</span><select id="assignSelect">' + analystOpts + '</select></label>' +
        '<div class="action-row">' + actionButtons(ev) + '</div>' +
        '<p class="triage-note" id="triageNote" aria-live="polite"></p></div>';

      $('assignSelect').addEventListener('change', function (e) {
        triage[ev.id] = triage[ev.id] || {};
        triage[ev.id].assignee = e.target.value;
        save(LS_TRIAGE, triage);
        renderQueue();
        $('triageNote').textContent = t('note.assigned', { name: analystLabel(e.target.value) });
      });
      Array.prototype.forEach.call(detailBody.querySelectorAll('.action-btn'), function (btn) {
        btn.addEventListener('click', function () {
          var target = btn.getAttribute('data-target');
          var res = applyTransition(statusOf(ev), target);
          var note = $('triageNote');
          if (!res.ok) { note.textContent = t('error.transition', { from: statusLabel(statusOf(ev)), to: statusLabel(target) }); return; }
          triage[ev.id] = triage[ev.id] || {};
          triage[ev.id].status = res.status;
          if (res.status === 'Closed' && typeof triage[ev.id].closeMins !== 'number') {
            triage[ev.id].closeMins = Math.max(1, ev.minsAgo);
          }
          if (res.status === 'Acknowledged' && triage[ev.id].assignee === undefined) {
            triage[ev.id].assignee = 'You (L1)';
          }
          save(LS_TRIAGE, triage);
          renderStats(); renderQueue(); renderDetail();
          var fresh = $('triageNote');
          if (fresh) fresh.textContent = t('note.now', { id: ev.id, status: statusLabel(res.status) });
          liveRegion.textContent = t('live.moved', { id: ev.id, status: statusLabel(res.status) });
        });
      });
    }

    function selectEvent(id) {
      selectedId = id;
      renderQueue();
      renderDetail();
      if (window.innerWidth < 900) {
        $('detailPanel').scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }

    function pick(arr) { return arr[Math.floor(Math.random() * arr.length)]; }

    function spawnSimEvent() {
      var tplIndex = Math.floor(Math.random() * SIM_POOL.length);
      var tpl = SIM_POOL[tplIndex];
      simSeq++;
      var ev = {
        id: 'EVT-' + simSeq,
        minsAgo: 0,
        type: tpl.type,
        host: pick(tpl.hosts),
        ip: tpl.knownBad ? pick(['203.0.113.44', '198.51.100.23', '192.0.2.77']) : '10.4.7.' + (20 + Math.floor(Math.random() * 200)),
        user: pick(tpl.users),
        count: pick(tpl.counts),
        asset: tpl.asset,
        success: !!tpl.success,
        knownBad: !!tpl.knownBad,
        expected: !!tpl.expected,
        title: tpl.title,
        simIndex: tplIndex,
        log: ''
      };
      ev.log = t('sim.log', { type: typeLabel(tpl.type), host: ev.host });
      simEvents.unshift(ev);
      simEvents = simEvents.slice(0, 30);
      save(LS_SIM, simEvents);
      events = simEvents.concat(SEED_EVENTS);
      renderStats(); renderQueue();
      var sev = classifySeverity(ev);
      liveRegion.textContent = t('live.newAlert', { sev: sevLabel(sev), title: titleLabel(ev), host: ev.host });
    }

    function setSim(on) {
      simOn = on;
      var btn = $('simToggle');
      btn.setAttribute('aria-pressed', on ? 'true' : 'false');
      btn.textContent = on ? t('sim.pause') : t('sim.run');
      if (on) {
        /* Single interval invariant: always clear any existing timer first,
           so language switches or repeated toggles can never duplicate it. */
        if (simTimer) { clearInterval(simTimer); simTimer = null; }
        spawnSimEvent();
        simTimer = setInterval(spawnSimEvent, 5000);
      } else if (!on && simTimer) {
        clearInterval(simTimer);
        simTimer = null;
      }
    }

    /* Wire up */
    var typeFilter = $('typeFilter');
    function renderTypeOptions() {
      var current = typeFilter.value || 'all';
      typeFilter.innerHTML = '';
      var allOpt = document.createElement('option');
      allOpt.value = 'all'; allOpt.textContent = t('type.all');
      typeFilter.appendChild(allOpt);
      Object.keys(TYPE_LABEL).forEach(function (k) {
        var o = document.createElement('option');
        o.value = k; o.textContent = typeLabel(k);
        typeFilter.appendChild(o);
      });
      typeFilter.value = current;
    }
    renderTypeOptions();
    typeFilter.addEventListener('change', function () { filters.type = typeFilter.value; renderQueue(); });
    $('statusFilter').addEventListener('change', function (e) { filters.status = e.target.value; renderQueue(); });
    $('searchInput').addEventListener('input', function (e) { filters.search = e.target.value; renderQueue(); });
    $('simToggle').addEventListener('click', function () { setSim(!simTimer); });
    $('resetBtn').addEventListener('click', function () {
      triage = JSON.parse(JSON.stringify(SEED_TRIAGE));
      simEvents = [];
      events = SEED_EVENTS.slice();
      selectedId = null;
      save(LS_TRIAGE, triage); save(LS_SIM, simEvents);
      detailBody.innerHTML = '<p class="detail-placeholder">' + escapeHtml(t('detail.placeholderReset')) + '</p>';
      renderStats(); renderQueue();
      liveRegion.textContent = t('live.reset');
    });

    document.addEventListener('atlas:langchange', function () {
      renderTypeOptions();
      renderSevFilters();
      renderStats();
      renderQueue();
      if (selectedId) renderDetail();
      var btn = $('simToggle');
      if (btn) btn.textContent = simOn ? t('sim.pause') : t('sim.run');
    });

    renderSevFilters();
    renderStats();
    renderQueue();
    selectEvent('EVT-1001');
  })();
}
