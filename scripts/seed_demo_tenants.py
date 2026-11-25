#!/usr/bin/env python3
"""Create the demo MSSP operator + managed tenants in S3, optionally pre-load repos and scans.

  python scripts/seed_demo_tenants.py              # users/tenants only (idempotent; keeps passwords)
  python scripts/seed_demo_tenants.py --reset      # new passwords
  python scripts/seed_demo_tenants.py --scans      # also add one public repo per tenant and run a scan

Plaintext passwords are written to .antares/demo-users.txt (gitignored); only salted hashes go to S3.
"""
import argparse, os, secrets, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from demo_app import service as svc, store  # noqa: E402

TENANTS = {
    "acme": {"name": "Acme Retail", "industry": "Retail / e-commerce", "repo": ("pygoat", "https://github.com/adeyosemanputra/pygoat", "CWE-78")},
    "globex": {"name": "Globex Bank", "industry": "Financial services", "repo": ("bottle", "https://github.com/bottlepy/bottle", "CWE-113")},
    "initech": {"name": "Initech Health", "industry": "Healthcare", "repo": ("pyyaml", "https://github.com/yaml/pyyaml", "CWE-502")},
}

ap = argparse.ArgumentParser(); ap.add_argument("--reset", action="store_true"); ap.add_argument("--scans", action="store_true")
a = ap.parse_args()
pw_file = ROOT / ".antares" / "demo-users.txt"
cfg = store.get("config/users.json")
if cfg is None or a.reset:
    pws = {"mssp": secrets.token_urlsafe(10)} | {t: secrets.token_urlsafe(10) for t in TENANTS}
    cfg = {"secret": secrets.token_hex(32), "tenants": {t: {"name": v["name"], "industry": v["industry"]} for t, v in TENANTS.items()},
           "users": {"mssp": {"hash": svc.hash_password(pws["mssp"]), "role": "operator", "tenant": None, "name": "MSSP SOC (operator)"}} |
                    {t: {"hash": svc.hash_password(pws[t]), "role": "tenant", "tenant": t, "name": f"{v['name']} admin"} for t, v in TENANTS.items()}}
    store.put("config/users.json", cfg)
    pw_file.parent.mkdir(exist_ok=True)
    pw_file.write_text("\n".join(f"{u}\t{p}" for u, p in pws.items()) + "\n"); pw_file.chmod(0o600)
    print("created users; passwords in", pw_file)
else:
    print("users exist (use --reset for new passwords)")

if a.scans:
    for tid, t in TENANTS.items():
        name, url, cwe = t["repo"]
        print(f"[{tid}] adding {name} ...", flush=True)
        try:
            svc.add_git(tid, url, None, name)
        except Exception as e:
            print("  add failed:", e); continue
        job = svc.start_scan(tid, name, cwe)
        while svc.JOBS[job["id"]]["status"] == "running":
            time.sleep(5)
        j = svc.JOBS[job["id"]]
        print(f"[{tid}] scan {cwe}: {j['status']} {j.get('error','')}", flush=True)
