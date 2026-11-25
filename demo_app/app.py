"""Foundry + Antares + CodeGuard live demo (AWS ap-south-1).

One-page UI that runs, on demand, against PyGoat:
  1. Antares-1B (SageMaker endpoint) shortlists files for a CWE
  2. Foundry (Anthropic on Bedrock) verifies findings on the narrowed scope
  3. CodeGuard prevention rules are synthesized and published to S3

Single job at a time, server-side token cap from config-pygoat-aws.yaml.
Auth/TLS are handled by Caddy in front (see aws/05_deploy_demo_host.sh).
"""
from __future__ import annotations

import glob
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import boto3
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent.parent
CONFIG = os.environ.get("DEMO_CONFIG", "config-pygoat-aws.yaml")
OUT = ROOT / "out-pygoat-aws"
JOBS_DIR = ROOT / "out-demo-jobs"
ENDPOINT = os.environ.get("SM_ENDPOINT", "foundry-demo-antares-1b")
BUCKET = os.environ["BUCKET"]
RULES_PREFIX = os.environ.get("RULES_PREFIX", "codeguard")
ALLOWED_CWES = {"CWE-78", "CWE-89", "CWE-94", "CWE-502", "CWE-918", "CWE-22", "CWE-798"}

app = FastAPI(title="Foundry + Antares + CodeGuard demo")
JOBS: dict[str, dict] = {}
LOCK = threading.Lock()
s3 = boto3.client("s3")
sm = boto3.client("sagemaker")


class RunReq(BaseModel):
    cwe: str = "CWE-78"
    limit: int | None = None   # optional unit cap; cost is bounded by budget.max_tokens in the config


def _run(job: dict, req: RunReq) -> None:
    log = (JOBS_DIR / f"{job['id']}.log").open("w", buffering=1)
    env = dict(os.environ, PYTHONUNBUFFERED="1", FOUNDRY_LLM="bedrock",
               PATH=f"{Path(sys.executable).parent}:{os.environ.get('PATH', '')}")

    def step(name: str, cmd: list[str]) -> int:
        job["step"] = name
        log.write(f"\n##### {name}\n$ {' '.join(cmd)}\n")
        p = subprocess.run(cmd, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        return p.returncode

    try:
        cli = [sys.executable, "-m", "foundry_poc.cli", "--config", CONFIG]
        loc = cli + ["localize", "--cwe", req.cwe, "--sagemaker-endpoint", ENDPOINT]
        if req.limit:
            loc += ["--limit", str(req.limit)]
        rc = step("1-2. Antares shortlist, then Foundry verification", loc)
        if rc:
            raise RuntimeError(f"localize exited {rc}")
        rules_out = OUT / "codeguard-rules"
        rc = step("3. Synthesize CodeGuard rules", cli + ["synthesize", "--cwe", req.cwe, "--output-dir", str(rules_out)])
        job["step"] = "4. Publish rules to S3"
        n = 0
        for src, dst in [(rules_out, "generated"), (ROOT / "rules", "rules")]:
            for f in sorted(Path(src).glob("*")):
                if f.is_file() and f.suffix in (".yaml", ".yml", ".md", ".mdc"):
                    s3.upload_file(str(f), BUCKET, f"{RULES_PREFIX}/{dst}/{f.name}"); n += 1
        gaps = OUT / "rule-gaps.jsonl"
        if gaps.exists():
            s3.upload_file(str(gaps), BUCKET, f"{RULES_PREFIX}/rule-gaps/pygoat-aws/rule-gaps.jsonl"); n += 1
        log.write(f"\nuploaded {n} objects to s3://{BUCKET}/{RULES_PREFIX}/\n")
        job["finished"] = time.time()          # before status: pollers stop at "done" and need results ready
        job["status"] = "done" if rc == 0 else "done-with-warnings"
    except Exception as e:  # noqa: BLE001
        log.write(f"\nERROR: {e}\n")
        job["finished"] = time.time(); job["status"] = "failed"; job["error"] = str(e)
    finally:
        job["step"] = None; job["finished"] = time.time(); log.close()


def _results(job: dict) -> dict:
    text = (JOBS_DIR / f"{job['id']}.log").read_text() if (JOBS_DIR / f"{job['id']}.log").exists() else ""
    shortlist = re.findall(r"^\s+(\d+)\. (\S+\.py)\s*$", text, re.M)
    scope = re.search(r"units in narrowed scope: (\d+) \(full scope: (\d+)\)", text)
    votes = {path: [v, n] for (v, n, path) in re.findall(r"^\s+vote (\d+)/(\d+) (\S+)$", text, re.M)}
    ant = re.search(r"antares returned (\d+) file\(s\) in ([\d.]+)s", text)
    runs = sorted(glob.glob(str(OUT / "foundry-run_*[0-9a-f].json")), key=os.path.getmtime)
    findings, budget = [], {}
    if runs and job.get("finished") and os.path.getmtime(runs[-1]) >= job["started"]:
        d = json.loads(Path(runs[-1]).read_text())
        budget = d.get("budget", {})
        findings = []
        for f in d.get("reported_findings", []):
            row = {k: f.get(k) for k in ("file", "line", "class", "severity", "verdict", "title", "symbol")}
            ev = (f.get("evidence") or [{}])[0]
            row["evidence"] = {"quote": ev.get("quote"), "line": ev.get("line"), "resolved": ev.get("resolved")}
            findings.append(row)
    return {"antares_shortlist": [f for _, f in shortlist], "units": scope.groups() if scope else None,
            "findings": findings, "tokens": budget.get("total_tokens"),
            "antares_seconds": float(ant.group(2)) if ant else None,
            "antares_votes": votes}


@app.post("/api/run")
def run(req: RunReq):
    if req.cwe not in ALLOWED_CWES:
        raise HTTPException(400, f"cwe must be one of {sorted(ALLOWED_CWES)}")
    with LOCK:
        if any(j["status"] == "running" for j in JOBS.values()):
            raise HTTPException(409, "a run is already in progress")
        JOBS_DIR.mkdir(exist_ok=True)
        job = {"id": uuid.uuid4().hex[:8], "status": "running", "step": "starting",
               "cwe": req.cwe, "started": time.time(), "finished": None}
        JOBS[job["id"]] = job
    threading.Thread(target=_run, args=(job, req), daemon=True).start()
    return job


@app.get("/api/jobs/{job_id}")
def job(job_id: str, tail: int = 80):
    j = JOBS.get(job_id)
    if not j:
        raise HTTPException(404)
    lf = JOBS_DIR / f"{job_id}.log"
    lines = lf.read_text().splitlines()[-tail:] if lf.exists() else []
    return {**j, "log": lines, "results": _results(j)}


@app.get("/api/status")
def status():
    try:
        ep = sm.describe_endpoint(EndpointName=ENDPOINT)["EndpointStatus"]
    except Exception as e:  # noqa: BLE001
        ep = f"unavailable ({type(e).__name__})"
    objs = []
    try:
        for o in s3.list_objects_v2(Bucket=BUCKET, Prefix=f"{RULES_PREFIX}/").get("Contents", []):
            objs.append({"key": o["Key"], "size": o["Size"], "modified": o["LastModified"].isoformat(),
                         "url": s3.generate_presigned_url("get_object", Params={"Bucket": BUCKET, "Key": o["Key"]}, ExpiresIn=3600)})
    except Exception as e:  # noqa: BLE001
        objs = [{"key": f"error: {e}"}]
    return {"region": os.environ.get("AWS_DEFAULT_REGION"), "antares_endpoint": ENDPOINT, "antares_status": ep,
            "bedrock_model": os.environ.get("FOUNDRY_BEDROCK_MODEL", "global.anthropic.claude-opus-5-5"),
            "bucket": BUCKET, "s3_objects": objs,
            "running": next((j["id"] for j in JOBS.values() if j["status"] == "running"), None),
            "last": max(JOBS.values(), key=lambda j: j["started"])["id"] if JOBS else None}


@app.get("/", response_class=HTMLResponse)
def index():
    return (Path(__file__).parent / "index.html").read_text()
