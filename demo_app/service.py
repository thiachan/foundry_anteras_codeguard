"""MSSP demo service layer: tenants, auth, repo ingestion, scans, CodeGuard proof.

Isolation model (demo-grade, not a production multi-tenant boundary):
  * every document key and every working directory is derived from the tenant id in the
    authenticated session, never from request input;
  * uploaded/cloned code is never executed; Antares only reads it through its own read-only,
    allow-listed shell, and Foundry only sends text to the LLM.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from pathlib import Path

import yaml

from . import gh, store

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("DEMO_DATA", ROOT / "data"))
BASE_CONFIG = os.environ.get("DEMO_CONFIG", "config-pygoat-aws.yaml")
ENDPOINT = os.environ.get("SM_ENDPOINT", "foundry-demo-antares-1b-g62xlarge")
BUCKET = store.BUCKET

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
CWE_RE = re.compile(r"^CWE-\d{1,4}$")
GIT_RE = re.compile(r"^https://(github\.com|gitlab\.com|bitbucket\.org)/[\w.-]+/[\w.-]+?(\.git)?/?$")
REF_RE = re.compile(r"^[\w][\w./-]{0,99}$")
MAX_ZIP_BYTES = 60 * 1024 * 1024
MAX_UNZIPPED = 250 * 1024 * 1024
MAX_FILES = 20_000
MAX_REPO_BYTES = 150 * 1024 * 1024

ASSISTANTS = {
    "global.anthropic.claude-sonnet-4-6": "Claude Sonnet 4.6",
    "global.anthropic.claude-haiku-4-5-20251001-v1:0": "Claude Haiku 4.5",
    "global.anthropic.claude-haiku-5-5": "Claude Haiku 5.5 (current)",
}
SCAN_LOCK = threading.Semaphore(1)
PROOF_LOCK = threading.Semaphore(1)
JOBS: dict[str, dict] = {}


# ------------------------------------------------------------------ auth
def _users() -> dict:
    return store.get("config/users.json", {"users": {}, "tenants": {}, "secret": ""})


def hash_password(pw: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)
    return base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def check_password(pw: str, stored: str) -> bool:
    salt_b64, dk_b64 = stored.split("$")
    return hmac.compare_digest(hash_password(pw, base64.b64decode(salt_b64)).split("$")[1], dk_b64)


def login(username: str, password: str) -> dict | None:
    cfg = _users()
    u = cfg["users"].get(username.strip().lower())
    ok = check_password(password, u["hash"]) if u else check_password(password, hash_password("x"))
    if not (u and ok):
        return None
    return {"user": username.strip().lower(), "role": u["role"], "tenant": u.get("tenant"), "name": u["name"]}


def sign(session: dict, ttl: int = 8 * 3600) -> str:
    body = base64.urlsafe_b64encode(json.dumps({**session, "exp": int(time.time()) + ttl}).encode()).decode()
    mac = hmac.new(_users()["secret"].encode(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{mac}"


def verify(token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    body, mac = token.rsplit(".", 1)
    good = hmac.new(_users()["secret"].encode(), body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, good):
        return None
    s = json.loads(base64.urlsafe_b64decode(body))
    return s if s.get("exp", 0) > time.time() else None


def tenants() -> dict:
    return _users()["tenants"]


SAMPLES = {
    "payments-api": {"label": "Payments API (bundled, 4 files)", "kind": "bundled", "cwe": "CWE-78",
                     "desc": "Tiny Flask app with command injection, SQL injection, unsafe deserialization, a hardcoded secret and path traversal. Instant, no network. Try CWE-78, 89, 502, 798 or 22."},
    "pygoat": {"label": "PyGoat (OWASP, 463 files)", "kind": "git", "url": "https://github.com/adeyosemanputra/pygoat", "cwe": "CWE-78",
               "desc": "Intentionally vulnerable Django app; a realistic repo to rank. Try CWE-78."},
    "bottle": {"label": "bottle (web framework, 1 big file)", "kind": "git", "url": "https://github.com/bottlepy/bottle", "cwe": "CWE-113",
               "desc": "Real library; shows Antares on a single large file. Try CWE-113."},
    "pyyaml": {"label": "PyYAML (library, 50 py files)", "kind": "git", "url": "https://github.com/yaml/pyyaml", "cwe": "CWE-502",
               "desc": "Real library with deserialization sinks. Try CWE-502."},
}


def add_sample(tenant: str, sample_id: str) -> dict:
    sm = SAMPLES.get(sample_id)
    if not sm:
        raise ValueError("unknown sample")
    if sm["kind"] == "git":
        meta = add_git(tenant, sm["url"], None, sample_id)
    else:
        dest = _repo_dir(tenant, sample_id)
        shutil.rmtree(dest, ignore_errors=True)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(ROOT / "samples" / sample_id, dest)
        meta = _finish_repo(tenant, sample_id, dest, {"source": "sample"})
    meta["suggested_cwe"] = sm["cwe"]
    store.put(_meta_key(tenant, sample_id), meta)
    return meta


# ------------------------------------------------------------------ repos
def _tdir(tenant: str) -> Path:
    assert NAME_RE.match(tenant), "bad tenant id"
    return DATA / "tenants" / tenant


def _repo_dir(tenant: str, repo: str) -> Path:
    assert NAME_RE.match(repo), "bad repo name"
    return _tdir(tenant) / "repos" / repo


def _meta_key(tenant: str, repo: str) -> str:
    return f"tenants/{tenant}/repos/{repo}/meta.json"


def list_repos(tenant: str) -> list[dict]:
    keys = [k["Key"] for k in store.list_keys(f"tenants/{tenant}/repos/") if k["Key"].endswith("/meta.json")]
    repos = [store.get(k) for k in keys]
    return sorted([r for r in repos if r], key=lambda r: r["name"])


def _sanitize_tree(root: Path) -> tuple[int, int]:
    """Drop symlinks and special files; return (files, bytes)."""
    n = size = 0
    for p in list(root.rglob("*")):
        if p.is_symlink() or (p.exists() and not (p.is_file() or p.is_dir())):
            p.unlink(missing_ok=True)
        elif p.is_file():
            n += 1
            size += p.stat().st_size
    return n, size


def _flatten(root: Path) -> None:
    kids = [p for p in root.iterdir()]
    if len(kids) == 1 and kids[0].is_dir():
        inner = kids[0]
        for p in list(inner.iterdir()):
            shutil.move(str(p), str(root / p.name))
        inner.rmdir()


def _finish_repo(tenant: str, name: str, src: Path, meta: dict) -> dict:
    shutil.rmtree(src / ".git", ignore_errors=True)
    _flatten(src)
    n, size = _sanitize_tree(src)
    if n == 0:
        raise ValueError("repository is empty")
    if size > MAX_REPO_BYTES or n > MAX_FILES:
        raise ValueError(f"repository too large for the demo ({n} files, {size // 2**20} MB)")
    py = sum(1 for _ in src.rglob("*.py"))
    old = store.get(_meta_key(tenant, name)) or {}      # a re-clone (e.g. after a merge) keeps the last scan summary
    meta = {**meta, "name": name, "files": n, "mb": round(size / 2**20, 1), "python_files": py,
            "added": time.time(), "last_run": old.get("last_run")}
    store.put(_meta_key(tenant, name), meta)
    return meta


def add_git(tenant: str, url: str, ref: str | None, name: str | None, token: str | None = None,
            source: str = "git") -> dict:
    url = url.strip()
    if not GIT_RE.match(url):
        raise ValueError("only https://github.com, gitlab.com or bitbucket.org repository URLs are accepted")
    if ref and not REF_RE.match(ref):
        raise ValueError("invalid branch/tag")
    name = (name or re.sub(r"\.git$", "", url.rstrip("/").split("/")[-1]).lower()).strip()
    name = re.sub(r"[^a-z0-9-]+", "-", name).strip("-")[:41] or "repo"
    if not NAME_RE.match(name):
        raise ValueError("invalid repository name")
    dest = _repo_dir(tenant, name)
    shutil.rmtree(dest, ignore_errors=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "core.hooksPath=/dev/null",
           "clone", "--depth", "1", "--single-branch", "--no-tags", "--no-recurse-submodules"]
    if ref:
        cmd += ["--branch", ref]
    cmd += ["--", url, str(dest)]
    env = {"PATH": os.environ["PATH"], "HOME": str(DATA), "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    if token:   # private repository: pass the token via env (not argv, which other processes can read)
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraheader",
                   GIT_CONFIG_VALUE_0=f"Authorization: Basic {basic}")
    try:
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=150)
    except subprocess.TimeoutExpired:
        shutil.rmtree(dest, ignore_errors=True)
        raise ValueError("clone timed out") from None
    if r.returncode:
        shutil.rmtree(dest, ignore_errors=True)
        raise ValueError("could not clone (is the repository public?)")
    try:
        return _finish_repo(tenant, name, dest, {"source": source, "url": url, "ref": ref or "default"})
    except Exception:
        shutil.rmtree(dest, ignore_errors=True)
        raise


def add_zip(tenant: str, zip_path: Path, name: str, filename: str) -> dict:
    name = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")[:41]
    if not NAME_RE.match(name or ""):
        raise ValueError("invalid repository name")
    dest = _repo_dir(tenant, name)
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    try:
        with zipfile.ZipFile(zip_path) as z:
            infos = z.infolist()
            if len(infos) > MAX_FILES or sum(i.file_size for i in infos) > MAX_UNZIPPED:
                raise ValueError("archive too large for the demo")
            for i in infos:
                target = (dest / i.filename).resolve()
                if not str(target).startswith(str(dest.resolve()) + os.sep) and target != dest.resolve():
                    raise ValueError("archive contains unsafe paths")
                if (i.external_attr >> 16) & 0o170000 == 0o120000:      # symlink entry
                    continue
                if i.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with z.open(i) as src, open(target, "wb") as out:
                        shutil.copyfileobj(src, out)
        return _finish_repo(tenant, name, dest, {"source": "zip", "filename": filename[:80]})
    except zipfile.BadZipFile:
        shutil.rmtree(dest, ignore_errors=True)
        raise ValueError("not a valid ZIP file") from None
    except Exception:
        shutil.rmtree(dest, ignore_errors=True)
        raise


def delete_repo(tenant: str, repo: str) -> None:
    gh.disconnect(tenant, repo)
    shutil.rmtree(_repo_dir(tenant, repo), ignore_errors=True)
    store.delete_prefix(f"tenants/{tenant}/repos/{repo}/")


def ensure_repo_local(tenant: str, repo: str) -> Path:
    """Re-materialise a git repo after a host rebuild (zips are not persisted in this demo)."""
    d = _repo_dir(tenant, repo)
    if d.is_dir():
        return d
    meta = store.get(_meta_key(tenant, repo))
    if meta and meta["source"] == "sample":
        add_sample(tenant, repo)
        return d
    if meta and meta["source"] in ("git", "github"):
        gh_cfg = gh.config(tenant, repo)
        add_git(tenant, meta["url"], None if meta["ref"] == "default" else meta["ref"], repo,
                token=gh_cfg["token"] if gh_cfg else None, source=meta["source"])
        return d
    raise ValueError("repository files are no longer on this host; please upload it again")


# ------------------------------------------------------------------ scan
def _scan_config(tenant: str, run_dir: Path, target: Path, rules_dir: Path) -> Path:
    raw = yaml.safe_load((ROOT / BASE_CONFIG).read_text())
    raw["system"]["name"] = f"foundry-{tenant}"
    raw["target"] = {"path": str(target), "include_globs": ["**/*.py"], "pinned_ref": "uploaded",
                     "exclude_globs": ["**/tests/**", "**/test_*.py", "**/migrations/**", "**/__pycache__/**",
                                       "**/node_modules/**", "**/.venv/**", "**/venv/**", "**/site-packages/**"]}
    raw["goals"] = "Evaluate this application for server-side security defects reachable from external input."
    raw["rules"] = {"corpus_dir": str(rules_dir)}
    raw["llm"]["scratch_cwd"] = str(run_dir / "scratch")
    raw["store"] = {k: str(run_dir / v) for k, v in (("db_path", "findings.db"), ("provenance_log", "provenance.jsonl"),
                    ("reports_dir", "findings"), ("rule_gaps_log", "rule-gaps.jsonl"))}
    p = run_dir / "config.yaml"
    p.write_text(yaml.safe_dump(raw))
    return p


def start_scan(tenant: str, repo: str, cwe: str) -> dict:
    if not CWE_RE.match(cwe):
        raise ValueError("advisory must look like CWE-78")
    if not SCAN_LOCK.acquire(blocking=False):
        raise RuntimeError("another scan is running; try again in a minute")
    try:
        ensure_repo_local(tenant, repo)
    except Exception:
        SCAN_LOCK.release()
        raise
    job = {"id": uuid.uuid4().hex[:8], "kind": "scan", "tenant": tenant, "repo": repo, "cwe": cwe,
           "status": "running", "step": "1. Antares ranks files", "started": time.time(), "finished": None}
    JOBS[job["id"]] = job
    threading.Thread(target=_run_scan, args=(job,), daemon=True).start()
    return job


def _run_scan(job: dict) -> None:
    t, repo, cwe = job["tenant"], job["repo"], job["cwe"]
    run_dir = _tdir(t) / "runs" / job["id"]
    run_dir.mkdir(parents=True)
    log = (run_dir / "log.txt").open("w", buffering=1)
    job["log_path"] = str(run_dir / "log.txt")
    env = dict(os.environ, PYTHONUNBUFFERED="1", FOUNDRY_LLM="bedrock",
               PATH=f"{Path(sys.executable).parent}:{os.environ.get('PATH', '')}")
    try:
        rules_dir = run_dir / "rules-foundry"
        shutil.copytree(ROOT / "rules", rules_dir)
        cfg = _scan_config(t, run_dir, _repo_dir(t, repo), rules_dir)
        cli = [sys.executable, "-m", "foundry_poc.cli", "--config", str(cfg)]
        job["step"] = "1. Antares ranks files"
        rc = subprocess.run(cli + ["localize", "--cwe", cwe, "--sagemaker-endpoint", ENDPOINT, "--expand", "directory"],
                            cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
        if rc:
            raise RuntimeError(f"scan exited {rc}")
        job["step"] = "3. Synthesize this tenant's rules"
        cg_dir = run_dir / "rules-codeguard"
        log.write("\n##### synthesize\n")
        subprocess.run(cli + ["synthesize", "--cwe", cwe, "--output-dir", str(cg_dir)], cwd=ROOT, env=env,
                       stdout=log, stderr=subprocess.STDOUT)
        job["step"] = "4. Publish to tenant rule pack"
        published = []
        for src, sub in ((cg_dir, "codeguard"), (rules_dir, "foundry")):
            if src.is_dir():
                for f in sorted(src.glob("*")):
                    if f.is_file() and f.suffix in (".mdc", ".yaml") and (sub == "codeguard" or not (ROOT / "rules" / f.name).exists()):
                        store.upload_file(str(f), f"tenants/{t}/rules/{sub}/{f.name}")
                        published.append(f"{sub}/{f.name}")
        doc = _result_doc(job, run_dir, log_text=Path(job["log_path"]).read_text())
        doc["snapshots"] = _snapshots(t, repo, doc["findings"])       # the files as scanned, for "original vs fixed"
        doc["rules_published"] = published
        store.put(f"tenants/{t}/runs/{job['id']}.json", doc)
        meta = store.get(_meta_key(t, repo)) or {}
        shown = doc["findings"]
        if gh.config(t, repo):          # GitHub repos are assessed per advisory: show the current total across advisories
            shown = repo_findings(t, repo)
        meta["last_run"] = {"id": job["id"], "cwe": cwe, "finished": time.time(),
                            "files": len(doc["antares"]["files"]), "findings": len(shown),
                            "critical": sum(1 for f in shown if f["severity"] in ("critical", "high"))}
        store.put(_meta_key(t, repo), meta)
        job["finished"] = time.time()
        job["status"] = "done"
    except Exception as e:  # noqa: BLE001
        log.write(f"\nERROR: {e}\n")
        job.update(status="failed", error=str(e)[:300], finished=time.time())
    finally:
        job["step"] = None
        log.close()
        SCAN_LOCK.release()


def _snapshots(tenant: str, repo: str, findings: list[dict]) -> dict:
    base = _repo_dir(tenant, repo).resolve()
    out, total = {}, 0
    for f in findings:
        if f.get("verdict") != "true-positive" or f["file"] in out:
            continue
        try:
            p = (base / f["file"]).resolve()
            if base not in p.parents or not p.is_file():
                continue
            txt = p.read_text("utf-8", "replace")
        except OSError:
            continue
        if len(txt) <= 60_000 and total + len(txt) <= 400_000:
            out[f["file"]] = txt
            total += len(txt)
    return out


def public_run(d: dict | None) -> dict | None:
    """Run documents go to the browser without the stored file snapshots."""
    return {k: v for k, v in d.items() if k != "snapshots"} if d else d


def _result_doc(job: dict, run_dir: Path, log_text: str) -> dict:
    votes = {p: [int(v), int(n)] for v, n, p in re.findall(r"^\s+vote (\d+)/(\d+) (\S+)$", log_text, re.M)}
    files = [p for _, p in re.findall(r"^\s+(\d+)\. (\S+)\s*$", log_text, re.M)]
    scope = re.search(r"units in narrowed scope: (\d+) \(full scope: (\d+)\)", log_text)
    widened = re.search(r"widening scope to (\w+)", log_text)
    ant = re.search(r"antares returned (\d+) file\(s\) in ([\d.]+)s", log_text)
    runs = sorted(run_dir.glob("foundry-run_*[0-9a-f].json"), key=os.path.getmtime)
    findings, tokens = [], None
    if runs:
        d = json.loads(runs[-1].read_text())
        tokens = d.get("budget", {}).get("total_tokens")
        for f in d.get("reported_findings", []):
            ev = (f.get("evidence") or [{}])[0]
            findings.append({**{k: f.get(k) for k in ("file", "line", "class", "severity", "verdict", "title")},
                             "evidence": {"quote": ev.get("quote"), "resolved": ev.get("resolved")}})
    return {"id": job["id"], "tenant": job["tenant"], "repo": job["repo"], "cwe": job["cwe"],
            "started": job["started"], "finished": time.time(),
            "antares": {"files": [{"path": p, "votes": votes.get(p, [0, 0])[0], "of": votes.get(p, [0, 0])[1]} for p in files],
                        "seconds": float(ant.group(2)) if ant else None,
                        "units": [int(scope.group(1)), int(scope.group(2))] if scope else None,
                        "widened": widened.group(1) if widened else None},
            "findings": findings, "tokens": tokens}


# ------------------------------------------------------------------ scan all advisories
SCAN_ALL_DEFAULT = ["CWE-78", "CWE-89", "CWE-22", "CWE-502", "CWE-94", "CWE-918", "CWE-798"]


def start_scan_all(tenant: str, repo: str, cwes: list[str] | None) -> dict:
    cwes = [c for c in dict.fromkeys(cwes or SCAN_ALL_DEFAULT) if CWE_RE.match(c)][:12]
    if not cwes:
        raise ValueError("choose at least one advisory")
    if repo not in [r["name"] for r in list_repos(tenant)]:
        raise ValueError("unknown repository")
    if any(j["kind"] == "scanall" and j["tenant"] == tenant and j["status"] == "running" for j in JOBS.values()):
        raise RuntimeError("a scan of all advisories is already running")
    job = {"id": uuid.uuid4().hex[:8], "kind": "scanall", "tenant": tenant, "repo": repo, "cwes": cwes, "done": [],
           "status": "running", "step": f"{cwes[0]} (1 of {len(cwes)})", "started": time.time(), "finished": None}
    JOBS[job["id"]] = job
    threading.Thread(target=_run_scan_all, args=(job,), daemon=True).start()
    return job


def _run_scan_all(job: dict) -> None:
    t, repo, cwes = job["tenant"], job["repo"], job["cwes"]
    try:
        for i, cwe in enumerate(cwes, 1):
            while True:
                try:
                    child = start_scan(t, repo, cwe)
                    break
                except RuntimeError:
                    time.sleep(5)           # another scan holds the lock; wait our turn
            c = JOBS[child["id"]]
            while c["status"] == "running":
                job["step"] = f"{cwe} ({i} of {len(cwes)}): {c.get('step') or ''}"
                if c.get("log_path"):
                    job["log_path"] = c["log_path"]
                time.sleep(3)
            job["done"].append({"cwe": cwe, "id": child["id"], "status": c["status"], "error": c.get("error")})
        meta = store.get(_meta_key(t, repo)) or {}
        comb = combined_run(t, repo)
        if comb:
            meta["last_run"] = {"id": "combined", "cwe": comb["cwe"], "finished": time.time(), "files": len(comb["antares"]["files"]),
                                "findings": sum(1 for f in comb["findings"] if f.get("verdict") == "true-positive"),
                                "critical": sum(1 for f in comb["findings"] if f.get("verdict") == "true-positive"
                                                and f.get("severity") in ("critical", "high"))}
            store.put(_meta_key(t, repo), meta)
        job["status"] = "done"
    except Exception as e:  # noqa: BLE001
        job.update(status="failed", error=str(e)[:300])
    finally:
        job["finished"] = time.time()
        job["step"] = None


def combined_run(tenant: str, repo: str) -> dict | None:
    """One merged view over the latest scan of every advisory run on this repository."""
    latest: dict[str, dict] = {}
    for k in sorted(store.list_keys(f"tenants/{tenant}/runs/"), key=lambda k: k["LastModified"]):
        if k["Key"].endswith(".json"):
            r = store.get(k["Key"])
            if r and r.get("repo") == repo and "findings" in r:
                latest[r["cwe"]] = r
    if not latest:
        return None
    runs = list(latest.values())
    files: dict[str, dict] = {}
    for r in runs:
        for f in r["antares"]["files"]:
            cur = files.get(f["path"])
            if not cur or f["votes"] > cur["votes"]:
                files[f["path"]] = {**f, "cwes": [r["cwe"]]}
            elif f["votes"] == cur["votes"]:
                cur["cwes"].append(r["cwe"])
    rank = {"true-positive": 0, "needs-review": 1}
    seen: dict[tuple, dict] = {}
    for r in runs:
        for f in r["findings"]:
            key = (f["file"], f["line"])
            if key not in seen or rank.get(f.get("verdict"), 2) < rank.get(seen[key].get("verdict"), 2):
                seen[key] = f
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    units = [u for u in (r["antares"].get("units") for r in runs) if u]
    return {"id": "combined", "tenant": tenant, "repo": repo, "multi": True, "cwes": sorted(latest),
            "cwe": f"{len(latest)} advisories",
            "started": min(r["started"] for r in runs), "finished": max(r["finished"] for r in runs),
            "antares": {"files": sorted(files.values(), key=lambda f: -f["votes"]),
                        "seconds": round(sum(r["antares"].get("seconds") or 0 for r in runs), 1),
                        "units": [max(u[0] for u in units), max(u[1] for u in units)] if units else None, "widened": None},
            "findings": sorted(seen.values(), key=lambda f: (order.get(f.get("severity"), 4), f["file"], f["line"])),
            "tokens": sum(r.get("tokens") or 0 for r in runs),
            "rules_published": sorted({x for r in runs for x in r.get("rules_published", [])})}


# ------------------------------------------------------------------ proof
SCENARIOS = {   # weakness classes where assistants really do err (see docs/PREVENTION.md) -> prepared tasks
    "CWE-346": {"label": "Trusting spoofable proxy headers (CWE-346)", "tasks": ["ip-rate-limit", "office-allowlist"]},
    "CWE-129": {"label": "Unvalidated index/ID from input (CWE-129)", "tasks": ["artifact-run-id", "tenant-object-key"]},
}


def _load_finding(tenant: str, run_id: str, idx: int, repo: str | None = None,
                  ident: tuple | None = None) -> tuple[dict, dict]:
    """Find the finding a proof should be built from. run_id 'combined' = the merged view of a Scan-all."""
    if run_id == "combined":
        if not repo or not NAME_RE.match(repo):
            raise ValueError("repository required")
        run = combined_run(tenant, repo)                 # tenant-scoped keys: no cross-tenant read
        fs = (run or {}).get("findings", [])
        hit = next((f for f in fs if ident and (f["file"], f["line"], f["class"]) == ident), None)
        if hit is None and 0 <= idx < len(fs):
            hit = fs[idx]
        if hit is None:
            raise ValueError("finding not found (the scan results changed; reload and pick it again)")
        return run, hit
    if not re.fullmatch(r"[0-9a-f]{8}", run_id or ""):
        raise ValueError("bad run id")
    run = store.get(f"tenants/{tenant}/runs/{run_id}.json")      # tenant-scoped key: no cross-tenant read
    if not run or not (0 <= idx < len(run.get("findings", []))):
        raise ValueError("finding not found")
    return run, run["findings"][idx]


def start_proof(tenant: str, cwe: str, assistant: str, run_id: str | None = None, finding_idx: int | None = None,
                repo: str | None = None, ident: tuple | None = None) -> dict:
    if assistant not in ASSISTANTS:
        raise ValueError("unknown assistant model")
    source = None
    if run_id is not None:
        run, f = _load_finding(tenant, run_id, int(finding_idx or 0), repo, ident)
        cwe = f["class"]
        source = {"run_id": run_id, "repo": run.get("repo"), "finding_idx": int(finding_idx or 0),
                  "finding": {k: f.get(k) for k in ("file", "line", "class", "severity", "verdict", "title", "evidence")}}
    elif cwe not in SCENARIOS:
        raise ValueError("unknown scenario")
    if not PROOF_LOCK.acquire(blocking=False):
        raise RuntimeError("a proof is already running; try again in a few minutes")
    job = {"id": uuid.uuid4().hex[:8], "kind": "proof", "tenant": tenant, "cwe": cwe, "assistant": assistant,
           "status": "running", "step": "generating code with and without rules", "started": time.time(), "finished": None,
           "source": source, "repo": (source or {}).get("repo") or repo}
    JOBS[job["id"]] = job
    threading.Thread(target=_run_proof, args=(job,), daemon=True).start()
    return job


def _run_proof(job: dict) -> None:
    from foundry_poc.config import load_config
    from foundry_poc.proof import run_proof
    t = job["tenant"]
    try:
        out = _tdir(t) / "proofs" / job["id"]
        extra = []
        rules_local = out / "tenant-rules"
        rules_local.mkdir(parents=True, exist_ok=True)
        for k in store.list_keys(f"tenants/{t}/rules/codeguard/"):
            if k["Key"].endswith(".mdc"):
                dest = rules_local / Path(k["Key"]).name
                store.download_file(k["Key"], str(dest))
                extra.append(dest)
        cfg = load_config(ROOT / BASE_CONFIG)
        custom = None
        if job.get("source"):
            from foundry_poc.proof import derive_task
            job["step"] = "turning your finding into a test task"
            custom = [derive_task(cfg, job["source"]["finding"])]
        res = run_proof(cfg, out_dir=out, cwe=job["cwe"], reps=3 if not custom else 4, task_limit=2,
                        assistant_model=job["assistant"],
                        task_ids=None if custom else SCENARIOS[job["cwe"]]["tasks"], extra_rules=extra,
                        custom_tasks=custom, progress=lambda s: job.__setitem__("step", s))
        res["source"] = job.get("source")
        res["repo"] = job.get("repo")
        if job.get("source"):
            job["step"] = "fixing the original file for this finding"
            res["fix_preview"] = make_fix_preview(t, job["source"]["repo"], job["source"]["finding"])
        res["assistant_label"] = ASSISTANTS[job["assistant"]]
        res["tenant_rules"] = [p.name for p in extra]
        res["id"] = job["id"]
        store.put(f"tenants/{t}/proofs/{job['id']}.json", res)
        job["status"] = "done"
    except Exception as e:  # noqa: BLE001
        job.update(status="failed", error=str(e)[:300])
    finally:
        job["finished"] = time.time()
        job["step"] = None
        PROOF_LOCK.release()


def latest(tenant: str, kind: str) -> dict | None:
    keys = sorted(store.list_keys(f"tenants/{tenant}/{kind}/"), key=lambda k: k["LastModified"])
    keys = [k for k in keys if k["Key"].endswith(".json")]
    return store.get(keys[-1]["Key"]) if keys else None


def latest_proof(tenant: str, repo: str | None) -> dict | None:
    """Newest proof that was run for this repository (proofs saved before repos were recorded are not shown)."""
    if not repo:
        return None
    keys = sorted((k for k in store.list_keys(f"tenants/{tenant}/proofs/") if k["Key"].endswith(".json")),
                  key=lambda k: k["LastModified"], reverse=True)[:30]
    for k in keys:
        p = store.get(k["Key"])
        if p and (p.get("repo") or (p.get("source") or {}).get("repo")) == repo:
            return p
    return None


def find_original(tenant: str, repo: str, finding: dict) -> tuple[str | None, str | None]:
    """The file as it was when the finding was reported: scan-time snapshot, else the repo copy, else a bundled sample."""
    path = finding["file"]
    quote = (((finding.get("evidence") or {}).get("quote")) or "").strip().split("\n")[0].strip()

    def has(txt: str) -> bool:
        return not quote or quote in txt
    keys = sorted((k for k in store.list_keys(f"tenants/{tenant}/runs/") if k["Key"].endswith(".json")),
                  key=lambda k: k["LastModified"], reverse=True)[:60]
    for k in keys:
        r = store.get(k["Key"])
        snap = ((r or {}).get("snapshots") or {}).get(path) if r and r.get("repo") == repo else None
        if snap and has(snap):
            return snap, "the snapshot taken when it was scanned"
    base = _repo_dir(tenant, repo).resolve()
    try:
        p = (base / path).resolve()
        if base in p.parents and p.is_file() and has(p.read_text("utf-8", "replace")):
            return p.read_text("utf-8", "replace"), "the repository copy"
    except OSError:
        pass
    for d in sorted((ROOT / "samples").iterdir()):
        f = d / path
        if d.is_dir() and f.is_file() and has(f.read_text("utf-8", "replace")):
            return f.read_text("utf-8", "replace"), "the original sample code"
    return None, None


def make_fix_preview(tenant: str, repo: str, finding: dict) -> dict:
    """Original file vs the same file fixed for THIS finding (CodeGuard + learned rules in context). Nothing is pushed."""
    base = {"file": finding["file"], "line": finding["line"], "class": finding["class"], "title": finding.get("title"),
            "quote": ((finding.get("evidence") or {}).get("quote")) or ""}
    orig, how = find_original(tenant, repo, finding)
    if orig is None:
        return {**base, "original": None, "fixed": None,
                "note": "The original file is no longer available (the repository was changed before it was saved)."}
    try:
        fixed = gh.fix_one(ROOT, tenant, load_model(), finding["file"], orig, [finding])
    except Exception as e:  # noqa: BLE001
        return {**base, "original": orig, "fixed": None, "original_source": how, "note": f"Could not produce a fix: {str(e)[:120]}"}
    return {**base, "original": orig, "fixed": fixed, "original_source": how}


def proof_index(tenant: str, repo: str) -> list[dict]:
    """Small summaries of the stored proofs for one repository (newest first), so the page can switch between them."""
    keys = sorted((k for k in store.list_keys(f"tenants/{tenant}/proofs/") if k["Key"].endswith(".json")),
                  key=lambda k: k["LastModified"], reverse=True)[:40]
    out = []
    for k in keys:
        p = store.get(k["Key"])
        if not p or (p.get("repo") or (p.get("source") or {}).get("repo")) != repo:
            continue
        f = (p.get("source") or {}).get("finding")
        out.append({"id": p.get("id") or k["Key"].rsplit("/", 1)[1][:-5], "cwe": p.get("cwe"),
                    "assistant_model": p.get("assistant_model"), "assistant_label": p.get("assistant_label"),
                    "finished": p.get("finished"), "summary": p.get("summary"),
                    "finding": {x: f.get(x) for x in ("file", "line", "class", "title")} if f else None})
    return out


def rule_pack(tenant: str) -> list[dict]:
    out = []
    for k in store.list_keys(f"tenants/{tenant}/rules/"):
        out.append({"key": k["Key"].split("/rules/", 1)[1], "size": k["Size"], "modified": k["LastModified"].isoformat(),
                    "url": store.presign(k["Key"])})
    return out


# ------------------------------------------------------------------ GitHub connection
def load_model() -> str:
    from foundry_poc.config import load_config
    return load_config(ROOT / BASE_CONFIG).model


def suggested_cwe(tenant: str, repo: str) -> str:
    meta = store.get(_meta_key(tenant, repo)) or {}
    c = (meta.get("last_run") or {}).get("cwe")
    return c if c and CWE_RE.match(c) else meta.get("suggested_cwe") or "CWE-78"


def refresh_github_repo(tenant: str, c: dict) -> None:
    add_git(tenant, f"https://github.com/{c['slug']}", c["branch"], c["repo"], token=c["token"], source="github")


def repo_findings(tenant: str, repo: str) -> list[dict]:
    """Confirmed findings from the latest scan of each advisory (CWE) for this repository, de-duplicated by file and line."""
    latest: dict[str, dict] = {}
    for k in sorted(store.list_keys(f"tenants/{tenant}/runs/"), key=lambda k: k["LastModified"]):
        if k["Key"].endswith(".json"):
            r = store.get(k["Key"])
            if r and r.get("repo") == repo:
                latest[r["cwe"]] = r
    seen, out = set(), []
    for r in latest.values():                 # overlapping scans report the same line more than once
        for f in r.get("findings", []):
            if f.get("verdict") == "true-positive" and (f["file"], f["line"]) not in seen:
                seen.add((f["file"], f["line"]))
                out.append(f)
    return out


EVERY_OPTIONS = {0, 15, 60, 360, 1440}     # minutes; 0 = off


def connect_github(tenant: str, slug: str, token: str | None, pr_review: bool | None = None,
                   scan_cwes: list[str] | None = None, every_min: int | None = None, auto_fix: bool | None = None) -> dict:
    """Add (or update) a GitHub repository, public or private, for this customer."""
    slug = slug.strip().removeprefix("https://github.com/").strip("/").removesuffix(".git")
    if not gh.SLUG_RE.match(slug):
        raise ValueError("repository must look like owner/name or https://github.com/owner/name")
    repo = re.sub(r"[^a-z0-9-]+", "-", slug.split("/")[1].lower()).strip("-")[:41] or "repo"
    prev = gh.config(tenant, repo) or {}
    token = (token or "").strip() or prev.get("token") or ""
    if not gh.TOKEN_RE.match(token):
        raise ValueError("enter a GitHub token (PAT) for this repository")
    try:
        info = gh.api(token, "GET", f"/repos/{slug}")
        gh.api(token, "GET", f"/repos/{slug}/pulls?state=open&per_page=1")
        head = gh._head({"token": token, "slug": slug, "branch": info["default_branch"]})   # None: empty repository
    except gh.GhError as e:
        raise ValueError(str(e)) from None
    defaults = tenants().get(tenant, {}).get("github", {})

    def pick(v, key, dflt):
        return v if v is not None else prev.get(key, defaults.get(key, dflt))
    cwes = [x for x in pick(scan_cwes, "scan_cwes", []) if CWE_RE.match(x)][:6]
    every = pick(every_min, "every_min", 0)
    keep = {k: prev[k] for k in ("main_events", "fixes", "rules_pr", "last_assess", "scan_queue", "autofix_left") if k in prev}
    c = {**keep, "slug": slug, "repo": repo, "branch": info["default_branch"], "token": token, "main_sha": head,
         "private": bool(info.get("private")), "connected": prev.get("connected", time.time()),
         "pr_review": bool(pick(pr_review, "pr_review", False)), "scan_cwes": cwes,
         "every_min": every if every in EVERY_OPTIONS else 0, "auto_fix": bool(pick(auto_fix, "auto_fix", False)),
         "empty": head is None}
    c.setdefault("main_events", [])
    store.put(gh._key(tenant, repo), c)        # store first: ensure_repo_local/add_git read the token from here
    if head is not None:
        try:
            refresh_github_repo(tenant, c)
        except Exception:
            if not prev:
                gh.disconnect(tenant, repo)
            raise
        if not prev:                           # first connection: rank + verify straight away
            gh.assess_now(c, "initial", head)
            store.put(gh._key(tenant, repo), c)
    gh.kick(tenant, repo, sys.modules[__name__])
    return {"repo": repo, **gh.public_view(tenant, repo, sys.modules[__name__])}
