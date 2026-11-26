#!/usr/bin/env python3
"""Add (or update) one managed customer without touching the others' passwords.

  python scripts/add_tenant.py meridian "Meridian Corp" "Insurance"           # creates login, appends to .antares/demo-users.txt
Meridian also gets GitHub defaults: PR review off, scan CWE-78/89/502/798 on every change to main, demo-code button on.
"""
import secrets, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from demo_app import service as svc, store  # noqa: E402

tid, name, industry = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = store.get("config/users.json")
t = cfg["tenants"].setdefault(tid, {})
t.update(name=name, industry=industry)
if tid == "meridian":
    t["github"] = {"repo_hint": "https://github.com/tyungchan/meridian-repo", "pr_review": False,
                   "scan_cwes": ["CWE-78", "CWE-89", "CWE-502", "CWE-798"], "demo_seed": True}
if tid not in cfg["users"]:
    pw = secrets.token_urlsafe(10)
    cfg["users"][tid] = {"hash": svc.hash_password(pw), "role": "tenant", "tenant": tid, "name": f"{name} admin"}
    f = ROOT / ".antares" / "demo-users.txt"
    f.write_text(f.read_text().rstrip("\n") + f"\n{tid}\t{pw}\n")
    print(f"created login {tid} / {pw}")
store.put("config/users.json", cfg)
print("tenants:", list(cfg["tenants"]))
