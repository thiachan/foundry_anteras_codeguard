"""MSSP portal for Foundry + Antares + CodeGuard on AWS.

Roles: `operator` (the MSSP's SOC; sees every tenant) and `tenant` (a managed customer; sees only
their own repositories, scans, rule pack and proofs). Tenant scope always comes from the signed
session, never from request parameters (operators may pass ?tenant=).
"""
from __future__ import annotations

import re
import threading

import os
import shutil
import tempfile
import time
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from . import service as svc
from . import gh, store

app = FastAPI(title="Foundry + Antares + CodeGuard managed service", docs_url=None, redoc_url=None)
COOKIE = "mssp_session"
FAILS: dict[str, list[float]] = {}


def me(request: Request) -> dict:
    s = svc.verify(request.cookies.get(COOKIE))
    if not s:
        raise HTTPException(401, "not signed in")
    return s


def scope(s: dict, tenant: str | None) -> str:
    """Resolve the tenant this request may act on."""
    if s["role"] == "operator":
        t = tenant or next(iter(svc.tenants()), None)
        if t not in svc.tenants():
            raise HTTPException(404, "unknown tenant")
        return t
    return s["tenant"]


class Login(BaseModel):
    user: str
    password: str


class GitRepo(BaseModel):
    url: str
    ref: str | None = None
    name: str | None = None


class Sample(BaseModel):
    id: str


class Scan(BaseModel):
    repo: str
    cwe: str


class GhConnect(BaseModel):
    repo: str
    token: str | None = None
    pr_review: bool | None = None
    scan_cwes: list[str] | None = None
    every_min: int | None = None
    auto_fix: bool | None = None


class GhSettings(BaseModel):
    pr_review: bool
    scan_cwes: list[str]
    every_min: int = 0
    auto_fix: bool = False


class ScanAll(BaseModel):
    repo: str
    cwes: list[str] | None = None


class Proof(BaseModel):
    cwe: str = "CWE-346"
    assistant: str = "global.anthropic.claude-sonnet-4-6"
    run_id: str | None = None
    finding_idx: int | None = None
    repo: str | None = None
    file: str | None = None
    line: int | None = None
    fclass: str | None = None


@app.post("/api/login")
def login(body: Login, request: Request, response: Response):
    ip = request.client.host if request.client else "?"
    recent = [t for t in FAILS.get(ip, []) if t > time.time() - 300]
    if len(recent) >= 8:
        raise HTTPException(429, "too many attempts; wait a few minutes")
    s = svc.login(body.user, body.password)
    if not s:
        FAILS[ip] = recent + [time.time()]
        raise HTTPException(401, "wrong user or password")
    response.set_cookie(COOKIE, svc.sign(s), httponly=True, secure=True, samesite="strict", max_age=8 * 3600)
    return s


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie(COOKIE)
    return {"ok": True}


@app.get("/api/me")
def whoami(s: dict = Depends(me)):
    tenants = svc.tenants()
    return {**s, "tenants": tenants if s["role"] == "operator" else {s["tenant"]: tenants[s["tenant"]]},
            "assistants": svc.ASSISTANTS, "scenarios": {k: v["label"] for k, v in svc.SCENARIOS.items()},
            "endpoint": svc.ENDPOINT, "bedrock_model": os.environ.get("FOUNDRY_BEDROCK_MODEL", "global.anthropic.claude-opus-5-5"),
            "region": os.environ.get("AWS_DEFAULT_REGION")}


@app.get("/api/repos")
def repos(tenant: str | None = None, s: dict = Depends(me)):
    return svc.list_repos(scope(s, tenant))


@app.post("/api/repos/git")
def add_git(body: GitRepo, tenant: str | None = None, s: dict = Depends(me)):
    try:
        return svc.add_git(scope(s, tenant), body.url, body.ref, body.name)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/samples")
def samples(s: dict = Depends(me)):
    return [{"id": k, "label": v["label"], "desc": v["desc"], "cwe": v["cwe"], "kind": v["kind"]} for k, v in svc.SAMPLES.items()]


@app.post("/api/repos/sample")
def add_sample(body: Sample, tenant: str | None = None, s: dict = Depends(me)):
    try:
        return svc.add_sample(scope(s, tenant), body.id)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/repos/zip")
async def add_zip(file: UploadFile = File(...), name: str = Form(...), tenant: str | None = None, s: dict = Depends(me)):
    t = scope(s, tenant)
    tmp = Path(tempfile.mkstemp(suffix=".zip")[1])
    try:
        size = 0
        with tmp.open("wb") as out:
            while chunk := await file.read(1 << 20):
                size += len(chunk)
                if size > svc.MAX_ZIP_BYTES:
                    raise HTTPException(413, f"ZIP larger than {svc.MAX_ZIP_BYTES // 2**20} MB")
                out.write(chunk)
        return svc.add_zip(t, tmp, name, file.filename or "upload.zip")
    except ValueError as e:
        raise HTTPException(400, str(e))
    finally:
        tmp.unlink(missing_ok=True)


@app.delete("/api/repos/{repo}")
def del_repo(repo: str, tenant: str | None = None, s: dict = Depends(me)):
    svc.delete_repo(scope(s, tenant), repo)
    return {"ok": True}


@app.post("/api/scan")
def scan(body: Scan, tenant: str | None = None, s: dict = Depends(me)):
    t = scope(s, tenant)
    if body.repo not in [r["name"] for r in svc.list_repos(t)]:
        raise HTTPException(404, "unknown repository")
    try:
        return svc.start_scan(t, body.repo, body.cwe.upper())
    except ValueError as e:
        raise HTTPException(400, str(e))
    except RuntimeError as e:
        raise HTTPException(409, str(e))


@app.get("/api/proofs")
def proofs(repo: str, tenant: str | None = None, s: dict = Depends(me)):
    return svc.proof_index(scope(s, tenant), repo)


@app.get("/api/proofs/{proof_id}")
def proof_one(proof_id: str, tenant: str | None = None, s: dict = Depends(me)):
    if not re.fullmatch(r"[0-9a-f]{8}", proof_id):
        raise HTTPException(404)
    d = store.get(f"tenants/{scope(s, tenant)}/proofs/{proof_id}.json")
    if not d:
        raise HTTPException(404)
    return d


@app.post("/api/proofs/{proof_id}/fix-preview")
def proof_fix_preview(proof_id: str, tenant: str | None = None, s: dict = Depends(me)):
    """Original file vs fixed file for the finding a stored proof was built from (for proofs saved before this existed)."""
    t = scope(s, tenant)
    if not re.fullmatch(r"[0-9a-f]{8}", proof_id):
        raise HTTPException(404)
    d = store.get(f"tenants/{t}/proofs/{proof_id}.json")
    if not d or not d.get("source"):
        raise HTTPException(404)
    d["fix_preview"] = svc.make_fix_preview(t, d["source"]["repo"], d["source"]["finding"])
    store.put(f"tenants/{t}/proofs/{proof_id}.json", d)
    return d["fix_preview"]


@app.post("/api/scan-all")
def scan_all(body: ScanAll, tenant: str | None = None, s: dict = Depends(me)):
    try:
        return svc.start_scan_all(scope(s, tenant), body.repo, [c.upper() for c in body.cwes] if body.cwes else None)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except RuntimeError as e:
        raise HTTPException(409, str(e))


@app.post("/api/proof")
def proof(body: Proof, tenant: str | None = None, s: dict = Depends(me)):
    try:
        return svc.start_proof(scope(s, tenant), body.cwe, body.assistant, body.run_id, body.finding_idx, body.repo,
                               (body.file, body.line, body.fclass) if body.file else None)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except RuntimeError as e:
        raise HTTPException(409, str(e))


@app.get("/api/jobs/{job_id}")
def job(job_id: str, s: dict = Depends(me)):
    j = svc.JOBS.get(job_id)
    if not j or (s["role"] != "operator" and j["tenant"] != s["tenant"]):
        raise HTTPException(404)
    log = []
    if j.get("log_path") and Path(j["log_path"]).exists():
        log = Path(j["log_path"]).read_text().splitlines()[-120:]
    out = {k: v for k, v in j.items() if k != "log_path"}
    out["log"] = log
    if j["kind"] == "scan" and j["status"] == "done":
        out["result"] = svc.public_run(store.get(f"tenants/{j['tenant']}/runs/{j['id']}.json"))
    if j["kind"] == "scanall" and j["status"] == "done":
        out["result"] = svc.combined_run(j["tenant"], j["repo"])
    if j["kind"] == "proof" and j["status"] == "done":
        out["result"] = store.get(f"tenants/{j['tenant']}/proofs/{j['id']}.json")
    return out


@app.get("/api/runs/{run_id}")
def run(run_id: str, tenant: str | None = None, s: dict = Depends(me)):
    d = store.get(f"tenants/{scope(s, tenant)}/runs/{run_id}.json")
    if not d:
        raise HTTPException(404)
    return svc.public_run(d)


@app.get("/api/latest")
def latest(kind: str, tenant: str | None = None, repo: str | None = None, s: dict = Depends(me)):
    t = scope(s, tenant)
    if kind == "proofs":
        return svc.latest_proof(t, repo)
    if kind == "runs" and repo:
        meta = store.get(f"tenants/{t}/repos/{repo}/meta.json") or {}
        lr = meta.get("last_run")
        if lr and lr["id"] == "combined":
            return svc.combined_run(t, repo)
        return svc.public_run(store.get(f"tenants/{t}/runs/{lr['id']}.json")) if lr else None
    raise HTTPException(400)


@app.get("/api/rules")
def rules(tenant: str | None = None, s: dict = Depends(me)):
    return svc.rule_pack(scope(s, tenant))


@app.get("/api/portfolio")
def portfolio(s: dict = Depends(me)):
    if s["role"] != "operator":
        raise HTTPException(403)
    rows = []
    for tid, t in svc.tenants().items():
        rs = svc.list_repos(tid)
        rows.append({"tenant": tid, "name": t["name"], "industry": t.get("industry"), "repos": rs,
                     "rules": len([k for k in svc.rule_pack(tid)])})
    return rows


@app.on_event("startup")
def _start_github_poller():
    threading.Thread(target=gh.poll_loop, args=(svc,), daemon=True).start()


def ghrepo(t: str, repo: str | None) -> str:
    """The GitHub-connected repository this request is about (the only one if none is named)."""
    names = gh.repos_of(t)
    if repo is None and len(names) == 1:
        return names[0]
    if not repo or not svc.NAME_RE.match(repo) or repo not in names:
        raise HTTPException(404, "this repository is not connected to GitHub")
    return repo


@app.get("/api/github")
def github_status(repo: str | None = None, tenant: str | None = None, s: dict = Depends(me)):
    t = scope(s, tenant)
    if repo is not None and repo not in gh.repos_of(t):
        return {"connected": False}
    names = gh.repos_of(t)
    r = repo or (names[0] if names else None)
    return gh.public_view(t, r, svc) if r else {"connected": False}


@app.post("/api/github/connect")
def github_connect(body: GhConnect, tenant: str | None = None, s: dict = Depends(me)):
    try:
        return svc.connect_github(scope(s, tenant), body.repo, body.token, body.pr_review, body.scan_cwes,
                                  body.every_min, body.auto_fix)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/github/sync")
def github_sync(repo: str | None = None, tenant: str | None = None, s: dict = Depends(me)):
    t = scope(s, tenant)
    gh.kick(t, ghrepo(t, repo), svc)
    return {"ok": True}


def _request(t: str, repo: str | None, what: str) -> dict:
    r = ghrepo(t, repo)
    c = gh.config(t, r)
    c["assess_request"] = what
    store.put(gh._key(t, r), c)
    gh.kick(t, r, svc)
    return {"ok": True}


@app.post("/api/github/assess")
def github_assess(repo: str | None = None, cycle: bool = False, tenant: str | None = None, s: dict = Depends(me)):
    """Assess now (rank + verify); with cycle=true CodeGuard then fixes and pushes to main, and main is re-assessed."""
    return _request(scope(s, tenant), repo, "cycle" if cycle else "assess")


@app.post("/api/github/install-rules")
def github_install(repo: str | None = None, tenant: str | None = None, s: dict = Depends(me)):
    t = scope(s, tenant)
    try:
        return gh.install_rules(svc.ROOT, t, ghrepo(t, repo))
    except gh.GhError as e:
        raise HTTPException(400, str(e))


@app.post("/api/github/settings")
def github_settings(body: GhSettings, repo: str | None = None, tenant: str | None = None, s: dict = Depends(me)):
    t = scope(s, tenant)
    r = ghrepo(t, repo)
    c = gh.config(t, r)
    c["pr_review"] = body.pr_review
    c["scan_cwes"] = [x for x in body.scan_cwes if svc.CWE_RE.match(x)][:6]
    c["every_min"] = body.every_min if body.every_min in svc.EVERY_OPTIONS else 0
    c["auto_fix"] = body.auto_fix
    store.put(gh._key(t, r), c)
    return gh.public_view(t, r, svc)


@app.post("/api/github/seed")
def github_seed(repo: str | None = None, tenant: str | None = None, s: dict = Depends(me)):
    t = scope(s, tenant)
    if not svc.tenants()[t].get("github", {}).get("demo_seed"):
        raise HTTPException(403, "demo code is not enabled for this customer")
    try:
        return gh.seed_repo(svc.ROOT, t, ghrepo(t, repo))
    except gh.GhError as e:
        raise HTTPException(400, str(e))


@app.post("/api/github/fix")
def github_fix(repo: str | None = None, tenant: str | None = None, s: dict = Depends(me)):
    t = scope(s, tenant)
    r = ghrepo(t, repo)
    findings = svc.repo_findings(t, r)
    if not findings:
        raise HTTPException(400, "no confirmed findings yet: run the scans first")
    try:
        return gh.start_fix(svc.ROOT, t, r, findings, svc.load_model())
    except gh.GhError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/github")
def github_disconnect(repo: str | None = None, tenant: str | None = None, s: dict = Depends(me)):
    t = scope(s, tenant)
    r = ghrepo(t, repo)
    gh.disconnect(t, r)
    meta = store.get(svc._meta_key(t, r))
    if meta:                                    # no token any more: back to a plain Git repo (scan + proof only)
        meta["source"] = "git"
        store.put(svc._meta_key(t, r), meta)
    return {"ok": True}


@app.get("/api/health")
def health():
    return {"ok": True}


@app.get("/", response_class=HTMLResponse)
def index():
    return (Path(__file__).parent / "index.html").read_text()
