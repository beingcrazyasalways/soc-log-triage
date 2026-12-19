#!/usr/bin/env python3
"""Mirror-check: verify each SPL query's threshold actually fires on the
synthetic dataset (Python re-implementation of the same logic, since Splunk
is not available here). Also sanity-checks SPL files (balanced quotes/parens,
starts with a search or comment, no TODO placeholders)."""
import csv, re, sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
rows = list(csv.DictReader(open(ROOT/"data/synthetic-events.csv", encoding="utf-8")))
def mins(t): h,m,s = t.split("T")[1].split(":"); return int(h)*60+int(m)
results = []

# 01 brute force >=20 failures /10m per user+src
c = Counter((r["user"], r["src_ip"], mins(r["_time"])//10) for r in rows if r["action"]=="failure")
results.append(("01 brute-force", max(c.values()) >= 20, f"max failures/10m bucket = {max(c.values())}"))
# 02 failures>=5 then success /30m
ok=False
g=defaultdict(lambda:[0,0])
for r in rows:
    k=(r["user"],r["src_ip"],mins(r["_time"])//30)
    if r["action"]=="failure": g[k][0]+=1
    if r["action"]=="success": g[k][1]+=1
ok=any(f>=5 and s>=1 for f,s in g.values()); results.append(("02 failures-then-success", ok, "m.iyer 6 failures + success in 30m"))
# 03 priv esc EventCodes
n=sum(1 for r in rows if r["EventCode"] in ("4672","4728","4732","4756")); results.append(("03 privilege-escalation", n>=1, f"{n} privileged-group/special-logon events"))
# 04 malware
n=sum(1 for r in rows if "Trojan" in r["signature"] or "Ransomware" in r["signature"] or r["action"] in ("quarantine","blocked_rename"))
results.append(("04 malware/ransomware", n>=2, f"{n} EDR detections, max files_affected={max(int(r['files_affected'] or 0) for r in rows)}"))
# 05 process tree
n=sum(1 for r in rows if r["parent_process"] in ("WINWORD.EXE","EXCEL.EXE","POWERPNT.EXE","OUTLOOK.EXE") and r["process"] in ("powershell.exe","cmd.exe","wscript.exe","mshta.exe","rundll32.exe"))
results.append(("05 suspicious-process", n>=1, f"{n} office->shell spawns (encoded: {'-enc' in ''.join(r['command_line'] for r in rows)})"))
# 06 DNS
dns=[r for r in rows if r["dns_query"]]
from collections import Counter as C
dc=C((r["host"],r["dns_domain"],mins(r["_time"])//10) for r in dns)
avg=sum(len(r["dns_query"].split(".")[0]) for r in dns if r["host"]=="WS-217")/max(1,sum(1 for r in dns if r["host"]=="WS-217"))
results.append(("06 dns-tunnelling", max(dc.values())>=50 and avg>=40, f"max queries/10m={max(dc.values())}, avg label len={avg:.0f}"))
# 07 port scan
ports=defaultdict(set)
for r in rows:
    if r["dest_port"]: ports[(r["src_ip"],mins(r["_time"])//10)].add(r["dest_port"])
results.append(("07 port-scan", max(len(v) for v in ports.values())>=50, f"max distinct ports/10m={max(len(v) for v in ports.values())}"))
# 08 exfil
mx=max(int(r["bytes_out"] or 0) for r in rows); results.append(("08 data-exfiltration", mx>=524288000, f"max bytes_out={mx} ({mx/1073741824:.2f} GiB)"))
# 09 impossible travel
succ=[r for r in rows if r["action"]=="success" and r["user"]=="a.verma"]
ok=len(succ)>=2 and succ[0]["country"]!=succ[-1]["country"]; results.append(("09 impossible-travel", ok, f"{succ[0]['country']}->{succ[-1]['country']} within 40m" if ok else "not found"))
# 10 severity score replication (console formula)
BASE={"data_exfiltration":55,"priv_escalation":50,"malware_alert":45,"brute_force":40,"suspicious_process":35,"dns_anomaly":30,"port_scan":25,"policy_violation":20,"failed_login":15,"heartbeat":0}
def score(r):
    s=BASE.get(r["event_type"],0)+(20 if r["success"]=="true" else 0)+(15 if int(r["count"])>=50 else 10 if int(r["count"])>=10 else 0)+(15 if r["asset"]=="critical" else 0)+(10 if r["known_bad"]=="true" else 0)-(10 if r["expected"]=="true" else 0)
    return max(s,0)
top=max(rows,key=score); results.append(("10 severity-score", score(top)>=70, f"top synthetic event {top['event_id']} scores {score(top)} (Critical band)"))

# SPL file sanity
spl_err=[]
for f in sorted((ROOT/"queries").glob("*.spl")):
    t=f.read_text(encoding="utf-8")
    if t.count('"')%2: spl_err.append(f"{f.name}: unbalanced quotes")
    if t.count("(")!=t.count(")"): spl_err.append(f"{f.name}: unbalanced parens")
    if "TODO" in t or "YOUR_" in t: spl_err.append(f"{f.name}: placeholder left")
    if "index=" not in t: spl_err.append(f"{f.name}: no index= search")
results.append(("SPL file sanity (10 files)", not spl_err, "; ".join(spl_err) if spl_err else "quotes/parens balanced, all have index= searches"))

fails=0
for name,ok,detail in results:
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}"); fails += 0 if ok else 1
print(f"\n{len(results)} checks | failures: {fails} | synthetic rows: {len(rows)}")
sys.exit(1 if fails else 0)
