"""Localizer: Antares CLI as a scope-reduction step before Foundry analysis.

Calls `antares query` to get a ranked file shortlist for a given CWE, then
expands the scope to include neighboring files (configurable), and patches
the Foundry config to run the pipeline on that narrowed scope only.

Prerequisites:
  - `antares` on PATH (pip install -e ../antares/explore/antares-cli)
  - mlx-lm server running on the configured endpoint
  - Target repo fetched (scripts/fetch_target.sh)

See docs/LOCALIZER.md for setup and usage.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


DEFAULT_ENDPOINT = "http://127.0.0.1:8080/v1/completions"
DEFAULT_MODEL = "antares-1b-shim"
EXPANSION_STRATEGIES = ("exact", "directory", "parent", "full")


def check_antares_cli() -> bool:
    """Return True if the `antares` CLI is available on PATH."""
    return shutil.which("antares") is not None


def check_server(endpoint: str = DEFAULT_ENDPOINT) -> bool:
    """Return True if the mlx-lm server responds at the given endpoint."""
    import urllib.request
    import urllib.error
    base = endpoint.rsplit("/", 1)[0] if "/completions" in endpoint else endpoint
    try:
        req = urllib.request.Request(f"{base}/models", method="GET")
        with urllib.request.urlopen(req, timeout=3) as resp:
            return resp.status == 200
    except (urllib.error.URLError, OSError):
        return False


def attempt_start_server(antares_repo: Path) -> bool:
    """Attempt to start the mlx-lm server via the Antares repo's serve.sh.

    Returns True if the server comes up within ~15 seconds.
    """
    serve_script = antares_repo / "scripts" / "serve.sh"
    if not serve_script.exists():
        return False

    print(f"  starting mlx-lm server via {serve_script} ...")
    subprocess.Popen(
        [str(serve_script), "antares"],
        cwd=str(antares_repo),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    for i in range(30):
        time.sleep(0.5)
        if check_server():
            print(f"  server ready ({(i+1)*0.5:.1f}s)")
            return True
    return False


def run_antares_cli(
    repo: Path,
    cwe: str,
    *,
    endpoint: str = DEFAULT_ENDPOINT,
    model: str | None = None,
) -> dict[str, Any]:
    """Call `antares query` and return the full JSON result.

    Raises RuntimeError if the CLI fails or returns unparseable output.
    """
    cmd = [
        "antares", "query", str(repo),
        "--cwe", cwe,
        "--endpoint", endpoint,
        "--format", "json",
        "--no-report",
    ]
    if model:
        cmd.extend(["--model", model])

    # Antares samples (temperature > 0): occasionally the agent ends without submitting a
    # shortlist and the CLI exits non-zero. Retry a few times before giving up.
    attempts = max(1, int(os.environ.get("FOUNDRY_ANTARES_RETRIES", "3")))
    for attempt in range(1, attempts + 1):
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            break
        print(f"  antares attempt {attempt}/{attempts} failed (exit {result.returncode}): "
              f"{result.stderr.strip().splitlines()[0] if result.stderr.strip() else ''}")
    if result.returncode != 0:
        raise RuntimeError(
            f"antares query failed (exit {result.returncode}):\n{result.stderr.strip()}"
        )

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as e:
        raise RuntimeError(
            f"antares query returned invalid JSON: {e}\nstdout: {result.stdout[:500]}"
        ) from e


def run_antares_ensemble(
    repo: Path,
    cwe: str,
    *,
    samples: int,
    endpoint: str = DEFAULT_ENDPOINT,
    model: str | None = None,
    max_files: int = 8,
) -> tuple[dict[str, Any], list[tuple[str, int]]]:
    """Run `antares query` several times in parallel and merge by agreement.

    Antares samples its answer (temperature > 0), so a single run can miss the right file.
    Files are ranked by how many samples returned them, then by their best rank. Returns a
    result shaped like one CLI result plus [(file, votes)] for display.
    """
    from concurrent.futures import ThreadPoolExecutor

    def one(_: int):
        try:
            return run_antares_cli(repo, cwe, endpoint=endpoint, model=model)
        except RuntimeError as e:
            print(f"  antares sample failed: {str(e).splitlines()[0]}")
            return None

    with ThreadPoolExecutor(max_workers=samples) as pool:
        results = [r for r in pool.map(one, range(samples)) if r is not None]
    if not results:
        raise RuntimeError(f"all {samples} antares samples failed")

    votes: dict[str, int] = {}
    best: dict[str, int] = {}
    for r in results:
        for f in r.get("findings", []):
            path = f.get("file_path", "")
            if not path:
                continue
            votes[path] = votes.get(path, 0) + 1
            best[path] = min(best.get(path, 999), f.get("submission_rank", 999))
    ranked = sorted(votes, key=lambda p: (-votes[p], best[p]))[:max_files]
    merged = {"findings": [{"file_path": p, "submission_rank": i + 1} for i, p in enumerate(ranked)],
              "samples": len(results)}
    return merged, [(p, votes[p]) for p in ranked]


def extract_files(antares_result: dict[str, Any]) -> list[str]:
    """Extract ranked file paths from the Antares CLI JSON output."""
    findings = antares_result.get("findings", [])
    files = []
    for f in sorted(findings, key=lambda x: x.get("submission_rank", 999)):
        path = f.get("file_path", "")
        if path and path not in files:
            files.append(path)
    return files


def expand_scope(
    files: list[str],
    target: Path,
    strategy: str = "directory",
) -> list[str]:
    """Expand Antares's exact file picks into include_globs for Foundry.

    Strategies:
      exact     — only Antares's submitted files (as literal paths)
      directory — all .py files in the same directories (default)
      parent    — directory + sibling directories one level up
      full      — ignore Antares output, return ["**/*.py"]
    """
    if strategy not in EXPANSION_STRATEGIES:
        raise ValueError(f"unknown expansion strategy: {strategy!r} (choose from {EXPANSION_STRATEGIES})")

    if strategy == "full":
        return ["**/*.py"]

    if not files:
        print("  warning: Antares returned no files; falling back to full scope")
        return ["**/*.py"]

    if strategy == "exact":
        existing = [f for f in files if (target / f).exists()]
        if not existing:
            print("  warning: none of Antares's files exist in target; falling back to directory")
            strategy = "directory"
        else:
            return existing

    dirs = {str(Path(f).parent) for f in files}

    if strategy == "parent":
        parents = {str(Path(d).parent) for d in dirs if Path(d).parent != Path(".")}
        dirs |= parents

    globs = sorted(f"{d}/*.py" for d in dirs if d != ".")
    if not globs:
        globs = ["*.py"]

    return globs


def generate_localized_config(
    base_raw: dict[str, Any],
    scope_globs: list[str],
    cwe: str,
) -> dict[str, Any]:
    """Patch a base config dict with dynamic scope from the localizer."""
    import copy
    cfg = copy.deepcopy(base_raw)
    cfg["target"]["include_globs"] = scope_globs
    cfg["goals"] = (
        f"Evaluate for {cwe} in the files Antares identified as likely vulnerable. "
        f"Focus detection on this weakness class and related patterns."
    )
    return cfg


def localize_and_run(
    cfg_path: Path,
    cwe: str,
    *,
    expand: str = "directory",
    endpoint: str = DEFAULT_ENDPOINT,
    model: str | None = None,
    antares_repo: Path | None = None,
    limit_units: int | None = None,
    sagemaker_endpoint: str | None = None,
) -> dict[str, Any]:
    """Full localize pipeline: Antares scopes, Foundry analyzes.

    Returns a dict with localizer metadata + the Foundry pipeline summary.
    """
    from .config import Config, load_config
    from .indexer import index_target
    from .orchestrator import run_pipeline

    base_cfg = load_config(cfg_path)

    # --- 0. Optional: serve Antares from a SageMaker endpoint instead of local mlx-lm ---
    sagemaker_endpoint = sagemaker_endpoint or os.environ.get("FOUNDRY_ANTARES_SAGEMAKER_ENDPOINT")
    if sagemaker_endpoint and not check_server(endpoint):
        from .sagemaker_proxy import serve
        port = int(endpoint.split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[-1])
        serve(sagemaker_endpoint, port=port, background=True)
        model = model or os.environ.get("ANTARES_MODEL") or "antares-1b"   # CLI requires an explicit model id
        print(f"  Antares served by SageMaker endpoint {sagemaker_endpoint} via 127.0.0.1:{port}")

    # --- 1. Check prerequisites ---
    if not check_antares_cli():
        print("ERROR: `antares` CLI not found on PATH.", file=sys.stderr)
        print("  Install: pip install -e ../antares/explore/antares-cli", file=sys.stderr)
        raise SystemExit(1)

    if not check_server(endpoint):
        print(f"Antares server not responding at {endpoint}")
        started = False
        if antares_repo and antares_repo.exists():
            started = attempt_start_server(antares_repo)
        if not started:
            print("ERROR: could not reach or start the mlx-lm server.", file=sys.stderr)
            print("  Start manually: cd ../antares && ./scripts/serve.sh antares", file=sys.stderr)
            raise SystemExit(1)

    if not base_cfg.target_path.exists():
        print("ERROR: target not fetched. Run: bash scripts/fetch_target.sh", file=sys.stderr)
        raise SystemExit(1)

    # --- 2. Run Antares CLI ---
    print(f"\n{'='*60}")
    print(f"LOCALIZER: Antares -> Foundry")
    print(f"{'='*60}")
    print(f"  cwe:       {cwe}")
    print(f"  target:    {base_cfg.target_path.name}")
    print(f"  expand:    {expand}")
    print(f"  endpoint:  {endpoint}")

    t0 = time.time()
    print(f"\n  running antares query ...")
    samples = max(1, int(os.environ.get("FOUNDRY_ANTARES_SAMPLES", "5")))
    antares_result, votes = run_antares_ensemble(
        base_cfg.target_path, cwe, samples=samples, endpoint=endpoint, model=model
    )
    antares_duration = time.time() - t0
    n_ok = antares_result["samples"]
    for path, v in votes:
        print(f"  vote {v}/{n_ok} {path}")

    files = extract_files(antares_result)
    print(f"  antares returned {len(files)} file(s) in {antares_duration:.1f}s:")
    for i, f in enumerate(files, 1):
        print(f"    {i}. {f}")

    # --- 3. Expand scope ---
    # Antares is noisy: its shortlist can contain only docs or function-less scripts, which leaves Foundry
    # nothing to analyse. If the scope is empty, widen it step by step instead of returning nothing.
    widened = None
    order = [expand] + [x for x in ("parent", "full") if x != expand and EXPANSION_STRATEGIES.index(x) > EXPANSION_STRATEGIES.index(expand)]
    for strategy in order:
        scope_globs = expand_scope(files, base_cfg.target_path, strategy=strategy)
        units_preview = index_target(base_cfg.target_path, scope_globs, base_cfg.exclude_globs)
        if units_preview:
            break
        print(f"  scope ({strategy}) has no analysable code units")
    if strategy != expand:
        widened = strategy
        print(f"  widening scope to {strategy} because the shortlist had no analysable code")
    print(f"\n  expanded scope ({strategy}):")
    for g in scope_globs:
        print(f"    {g}")
    print(f"  units in narrowed scope: {len(units_preview)} "
          f"(full scope: {len(index_target(base_cfg.target_path, base_cfg.include_globs, base_cfg.exclude_globs))})")

    # --- 4. Run Foundry on narrowed scope ---
    print(f"\n  running Foundry pipeline on narrowed scope ...")
    localized_raw = generate_localized_config(base_cfg.raw, scope_globs, cwe)
    localized_cfg = Config(raw=localized_raw, root=base_cfg.root)

    summary = run_pipeline(localized_cfg, limit_units=limit_units)

    # --- 5. Wrap result ---
    return {
        "localizer": {
            "cwe": cwe,
            "expansion_strategy": expand,
            "antares_files": files,
            "antares_duration_s": round(antares_duration, 1),
            "scope_globs": scope_globs,
            "units_narrowed": len(units_preview),
        },
        "pipeline": summary,
    }
