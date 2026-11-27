# Running Foundry + Antares + CodeGuard on your own AWS (Mumbai, ap-south-1)

Everything runs in one AWS account. Nothing needs a Cursor license or a Mac.

```
 browser ──HTTPS──▶ demo.<your-domain>  (EC2 + Elastic IP, Caddy TLS + basic auth)
                         │  demo_app (FastAPI) runs the pipeline on PyGoat
          ┌──────────────┼──────────────────────────────┐
          ▼              ▼                              ▼
  Antares-1B on     Foundry LLM calls              CodeGuard rules +
  SageMaker (vLLM,  Amazon Bedrock                 rule-gaps.jsonl
  GPU endpoint)     global.anthropic.claude-opus-5-5   ▶ S3 bucket
```

| Piece | What | Where |
|---|---|---|
| Antares-1B | `fdtn-ai/antares-1b` (Apache-2.0, gated on HF) served by vLLM (AWS LMI container 0.38.0) | SageMaker real-time endpoint `foundry-demo-antares-1b-g62xlarge` (`ml.g6.2xlarge`, see GPU capacity) |
| Foundry LLM | new `bedrock` backend in `foundry_poc/llm.py` (Converse API) | Bedrock, model `global.anthropic.claude-opus-5-5` |
| `localize` | unchanged Antares CLI → local SigV4 proxy (`foundry_poc/sagemaker_proxy.py`) → SageMaker | `foundry localize --sagemaker-endpoint NAME` |
| CodeGuard | `rules/*.yaml`, generated CodeGuard rules, `rule-gaps.jsonl` | `s3://foundry-demo-<account>-ap-south-1/codeguard/` |
| Demo UI | `demo_app/` | EC2 `t3.large` behind Caddy |

All resources are named `foundry-demo-*` and tagged `project=foundry-demo`.

## Prerequisites (one-time, console steps)

1. **IAM user**; `aws/iam-policy-foundry-demo-deployer.json` is a least-privilege, region-agnostic policy that covers every script here (a policy limited to one region blocks SageMaker/EC2 elsewhere); export `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION=ap-south-1` as plain environment variables.
2. **Bedrock model access** for Anthropic models in ap-south-1. Verify: `aws bedrock-runtime converse --model-id global.anthropic.claude-opus-5-5 ...`. Your organisation's SCPs may block some models (Fable models were blocked in our account).
3. **SageMaker quota** `ml.g5.xlarge for endpoint usage` ≥ 1.
4. **Hugging Face**: accept the terms at <https://huggingface.co/fdtn-ai/antares-1b>, then `export HF_TOKEN=<read token>`.
5. Python 3.11+ and the AWS CLI (`pip install awscli boto3 huggingface_hub`).

> **Data residency.** `global.*` Bedrock profiles may route inference outside India. For an "everything stays in India" story use `in.anthropic.claude-opus-5` (one version older) via `FOUNDRY_BEDROCK_MODEL`.

## Build

```bash
aws/01_bootstrap.sh                 # S3 bucket (private, encrypted, versioned) + SageMaker role
HF_TOKEN=... aws/02_upload_weights.sh   # HF → local → s3://…/models/antares-1b/ (3.4 GB)
python aws/03_deploy_endpoint.py --smoke   # SageMaker endpoint, waits until InService
aws/04_sync_rules.sh                # rules/*.yaml + rule-gaps.jsonl → S3
aws/05_deploy_demo_host.sh          # EC2 + Elastic IP + Caddy + demo app
```

**GPU capacity.** AWS can return `InsufficientInstanceCapacity` for `ml.g5.xlarge` (it did, after a ~30 min wait). Run a second attempt in parallel on a different type, keep whichever comes up and delete the other:

```bash
python aws/03_deploy_endpoint.py --instance-type ml.g6.xlarge --suffix=-g6 --smoke
```
Point the app at the winner with `ANTARES_ENDPOINT` in `aws/config.env` (and `FOUNDRY_ANTARES_SAGEMAKER_ENDPOINT` for the CLI), then delete the losers.

In our run (Nov 2026, ap-south-1) `ml.g5.xlarge` and `ml.g6.xlarge` both failed with `InsufficientInstanceCapacity` after ~30 min each; launching `g5.2xlarge`, `g6.2xlarge`, `g6e.xlarge` and `g4dn.xlarge` in parallel got `g6.2xlarge` (L4 GPU, bf16) and `g4dn.xlarge` (T4, fp16) InService in ~10 min. We kept `g6.2xlarge` for bf16 fidelity.

The LMI container serves `{"inputs": ..., "parameters": ...}` on `/invocations`, not OpenAI completions, so `foundry_poc/sagemaker_proxy.py` translates request/response and emits the SSE stream the Antares CLI expects.

### Domain (Cloudflare)

`05_deploy_demo_host.sh` prints an Elastic IP. In Cloudflare add **A `demo` → that IP, DNS only (grey cloud)**. Caddy fetches a Let's Encrypt certificate automatically once it resolves (give it a minute). Login is user `demo` with the password in `.antares/demo-password`. Keep the record grey until HTTPS works; if you later turn the proxy on, set Cloudflare SSL mode to *Full (strict)*.

## Demo script: CWE-78 on PyGoat

Open the site and click **Run demo** with `CWE-78`, or run the same thing from a terminal:

```bash
bash scripts/fetch_target.sh pygoat
export FOUNDRY_LLM=bedrock FOUNDRY_ANTARES_SAGEMAKER_ENDPOINT=foundry-demo-antares-1b
python -m foundry_poc.cli --config config-pygoat-aws.yaml localize --cwe CWE-78 --limit 40
python -m foundry_poc.cli --config config-pygoat-aws.yaml synthesize --cwe CWE-78
aws/04_sync_rules.sh out-pygoat-aws/rule-gaps.jsonl
```

Verified result (PyGoat, CWE-78, `--limit 40`): Antares returned `dockerized_labs/command_injection_lab/app.py` in ~21 s (narrowed scope: 4 of 308 units); Foundry on Opus 5.5 reported CWE-78 **critical, true-positive** at `app.py:19` (`Popen(..., shell=True)` on the `domain` form field) plus an `eval()` CWE-94 critical, for ~9k tokens. CodeGuard already covers CWE-78 (`rules/py-shell-injection.yaml`), so `synthesize` correctly reports *no rule gaps* for it; the published corpus includes the rules previously synthesized from gaps (e.g. CWE-346, CWE-129) and their `rule-gaps.jsonl` provenance.

Talk track:

1. **Antares (SageMaker) finds WHERE.** A 1B model, hosted by you, returns a ranked file shortlist for CWE-78 in under a minute. Show the endpoint in the SageMaker console: your account, your region.
2. **Foundry (Bedrock) proves WHAT.** The governed pipeline runs only on the narrowed scope and reports evidence-backed, verified findings (`subprocess.Popen(..., shell=True)` in PyGoat's command-injection lab). Show the token count: smaller scope, smaller bill.
3. **CodeGuard prevents the next one.** Rule gaps become prevention rules, published to S3 where any coding assistant can load them. Show the objects under `codeguard/`.

## Cost (approximate; check current pricing)

* SageMaker `ml.g5.xlarge`/`ml.g6.xlarge`: ~US$1+/hour while the endpoint exists.
* EC2 `t3.large` + Elastic IP: well under US$0.2/hour.
* Bedrock: pay per token; the app caps each run (`--limit`, and `budget.max_tokens` in `config-pygoat-aws.yaml`).

**Delete the endpoint when you are not demoing** (it bills while InService): `aws/teardown.sh`.

## Teardown (one command)

```bash
aws/teardown.sh            # lists everything, asks you to type "delete"
aws/teardown.sh --yes      # no prompt
KEEP_BUCKET=1 aws/teardown.sh --yes   # keep weights + rules in S3
```
Then remove the Cloudflare A record.

## Security notes

* The demo site spends Bedrock tokens: it sits behind basic auth, runs one job at a time, and the instance role is scoped to this endpoint, this bucket and Anthropic models.
* Rotate the Hugging Face token and the IAM keys after the demo.
* HTTPS (443) is limited to the viewer IPs in `DEMO_ALLOWED_CIDRS` (`DEMO_ALLOWED_CIDRS=<ip>/32 aws/05_deploy_demo_host.sh`); port 80 is closed (open it with `DEMO_OPEN_PORT80=1` only for first certificate issuance or the ~60-day renewal). No SSH (instance boot log: `aws ec2 get-console-output`).

## Limits of this build

* `prevention` and `baseline` still use the Cursor SDK directly (`FOUNDRY_LLM=bedrock` covers `run`, `localize`, `synthesize`).
* The endpoint is a single instance with no autoscaling.

## Managed-service portal (multi-tenant)

The web app is an MSSP portal. Accounts are created by `python scripts/seed_demo_tenants.py` (salted hashes
in S3; plaintext passwords in `.antares/demo-users.txt`, gitignored):

* `mssp` (operator): sees every tenant, the Portfolio tab and a customer switcher.
* `acme`, `globex`, `initech` (customers): see only their own repositories, scans, rule pack and proofs.
  Tenant scope always comes from the signed session cookie, never from request parameters.

Add repositories by public Git URL (github.com, gitlab.com, bitbucket.org; shallow clone, no submodules) or by
ZIP upload (60 MB; unsafe paths and symlinks are rejected). Antares ranks files in any language; Foundry verification
is Python-only. `python scripts/seed_demo_tenants.py --scans` pre-loads one public repo and scan per tenant.
The CodeGuard proof tab runs `foundry_poc/proof.py`; see `docs/MSSP-OFFERING.md` for the evidence and positioning.

## Add repository -> GitHub (PAT): rank, fix, push, re-assess

The 4th way to add a repository (after Samples, public Git URL and ZIP). Works with public and private repos; several per customer.

1. Create a fine-grained token for that one repo: Contents RW, Pull requests RW, Commit statuses RW, Metadata R.
2. Portal -> **Add -> GitHub (PAT)**: repo link, token, how often Foundry re-assesses (never / 15 min / hourly / 6 h / daily),
   and whether CodeGuard fixes automatically. Antares ranks the files and Foundry verifies straight away.
3. **Change review** tab (per selected repo): *Assess now* (rank + verify), *Fix & push to main* (CodeGuard + learned rules rewrite the
   affected files and commit to the default branch), *Run full cycle* (assess, fix, push, re-check), *Settings* (schedule, advisories,
   auto-fix, PR review, replace token, disconnect). Stage boxes turn blue while running and green when done.
4. The host cannot receive GitHub webhooks (443 is restricted), so it polls each repo every 45 s (outbound only): a new commit on the
   default branch re-assesses, a due schedule re-assesses, and an optional PR review comments on pull requests with one-click fixes.

Limits: Foundry verification and the automatic fix are Python-only; the PR review works for any language. A fix is committed directly to
the default branch (no PR) - protect the branch and it will be refused. Auto-fix does at most 2 rounds per assessment. The token is kept
in the tenant's S3 prefix and never returned to the browser.
