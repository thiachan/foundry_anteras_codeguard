# Foundry Security Spec in the real world

This repo is a proof of concept. It implements the
[Foundry security harness specification](https://github.com/CiscoDevNet/foundry-security-spec)
and demonstrates it against multiple real targets:
[Langflow](https://github.com/langflow-ai/langflow) (governance thesis),
[MLflow](https://github.com/mlflow/mlflow) (scale validation), and
[PyGoat](https://github.com/adeyosemanputra/pygoat) (Antares integration demo).

## What Foundry is

Foundry is a **governance and repeatability layer over the model you already trust**.
It does not make the model smarter, it makes the output *verifiable, tiered,
auditable, bounded, repeatable, and self-improving*. The same model, wrapped in the
harness, produces findings a security program can build a process on. Without it, you
get an answer you have to trust on faith.

The full thesis and the evidence behind it: **[VALUE.md](docs/VALUE.md)**.

## The integrated security loop: Antares + Foundry + CodeGuard

Foundry is one part of a larger loop where three Cisco-originated projects each
address a different phase of the security lifecycle:

```
  ┌─────────────────────────────────────────────────────────────────────┐
  │                                                                     │
  │   ANTARES                FOUNDRY                 CODEGUARD          │
  │   Advisory → Scope       Detect + Triage         IDE Prevention     │
  │                                                                     │
  │   "Which files are       "Is it real? Is it      "Never write it    │
  │    likely affected?"      verified? Log it."      again, anywhere." │
  │                                                                     │
  │        │                      │                       │             │
  │        │  CWE + file list     │  rule-gaps.jsonl      │  fewer      │
  │        ▼                      ▼                       ▼  vulns      │
  │   ┌─────────┐           ┌──────────┐           ┌──────────┐         │
  │   │ Scope   │──────────▶│ Governed │──────────▶│ Prevent  │         │
  │   │ narrow  │           │ evaluate │           │ at the   │────┐    │
  │   └─────────┘           └──────────┘           │ keystroke│    │    │
  │                                                └──────────┘    │    │
  │                                                                │    │
  │        ◀───────────────────────────────────────────────────────┘    │
  │                     next run finds less                             │
  └─────────────────────────────────────────────────────────────────────┘
```

| Project | Role | Input | Output |
|---------|------|-------|--------|
| **[Antares](https://huggingface.co/collections/fdtn-ai/antares)** | Localize: identify which files are likely affected by a CWE | Security advisory | Ranked file shortlist |
| **[Foundry](https://github.com/CiscoDevNet/foundry-security-spec)** | Evaluate: governed detection, evidence-gated triage, deduplication | Code scope + rules | Verified findings + rule-gaps |
| **[CodeGuard](https://project-codeguard.org/)** | Prevent: embed rules into AI coding agents so the weakness cannot be reintroduced | Rule-gaps | Always-on IDE guardrails |

Each detection dollar spent once compounds into prevention everywhere, forever. The
`codeguard-*` rules governing *this very workspace* are the same format, the loop
is already in operation.

Deep dive: **[CODEGUARD.md](docs/CODEGUARD.md)** and **[LOCALIZER.md](docs/LOCALIZER.md)**.

## Managed Code Security: the AWS demo platform

This fork turns the loop above into a **multi-tenant managed service** that an MSSP can run on its own AWS
account and show to customers: **Antares** ranks the files, **Foundry** verifies them with quoted evidence,
**CodeGuard** fixes the code and pushes it back, and Foundry re-checks on a schedule. It runs in AWS Mumbai
(`ap-south-1`) and is meant for a demo or proof of value, not for production.

**What a customer or MSSP can do in the portal**

| Tab | What it does |
|-----|--------------|
| **Exposure scan** | Pick a repository and a CWE, or **Scan all advisories**. Antares ranks files, Foundry verifies, the evidence gate keeps only findings whose quoted line exists. |
| **CodeGuard proof** | A/B test of whether rules change what an AI coding assistant writes (no rules, generic CodeGuard, learned rules), with the **original file next to the fixed file** for the chosen finding. |
| **Change review** | For repositories added with **GitHub (PAT)**: verdict, confirmed findings, **Run full cycle** (assess, fix, push to the default branch, re-check), a **schedule** for periodic Foundry re-assessment, optional pull request review with one-click suggestions, and a history of every assessment. |
| **Portfolio** | The MSSP operator's view across all customers (operator login only). |

Four ways to add a repository: a bundled **sample**, a **public Git URL**, a **ZIP upload**, or **GitHub (PAT)**
(public or private). The first three support the scan and the proof; only GitHub (PAT) can push fixes, review
pull requests and re-assess on a schedule, because only it has a token.

### Architecture

The same diagrams, drawn in detail, are in **[docs/architecture.html](docs/architecture.html)** (open it in a browser).

```mermaid
flowchart LR
  subgraph PEOPLE["People"]
    OP["MSSP operator"]
    CU["Managed customer"]
  end
  DNS["Cloudflare DNS<br/>A record, DNS only"]
  GH["GitHub<br/>public or private repository"]
  subgraph AWS["AWS ap-south-1"]
    subgraph VM["EC2 host, t3.large, Elastic IP<br/>security group: 443 from 2 IPs, 80 closed, no SSH"]
      CADDY["Caddy<br/>HTTPS, Let's Encrypt"]
      subgraph PORTAL["Portal: uvicorn FastAPI, systemd, one process"]
        AUTH["Sign-in and tenant scope"]
        REPOS["Add repository<br/>sample, Git, ZIP, GitHub PAT"]
        JOBS["Job runner<br/>scan, scan all, proof"]
        POLL["Poller and scheduler<br/>every 45 s"]
        FIX["Fixer"]
        PRR["PR reviewer"]
      end
      subgraph CLI["Child process per scan: python -m foundry_poc.cli"]
        FND["Foundry roles<br/>Orchestrator, Indexer, Detector,<br/>Triager + evidence gate, Reporter"]
        ANT["Antares client + local relay"]
        SYN["Synthesizer"]
      end
    end
    BR["Amazon Bedrock<br/>Claude Opus 5.5, Sonnet 4.6, Haiku"]
    SM["SageMaker endpoint<br/>g6.2xlarge, AWS LMI container<br/>Antares-1B"]
    S3[("S3 bucket<br/>tenants, runs, proofs, rules,<br/>certificate backup, weights")]
  end
  OP -->|"1 HTTPS 443"| CADDY
  CU -->|"1 HTTPS 443"| CADDY
  DNS -.->|"resolves to the Elastic IP"| CADDY
  CADDY -->|"2 local port 8000"| PORTAL
  JOBS -->|"3 spawns"| CLI
  ANT -->|"4 five samples"| SM
  FND -->|"5 detect, triage"| BR
  SYN -->|"6 rules"| S3
  PORTAL -->|"8 fix, review, proof"| BR
  PORTAL <-->|"7 outbound HTTPS only"| GH
  PORTAL --> S3
  S3 -.->|"model weights"| SM
```

1. **Browser to Caddy** over HTTPS 443. Only two source IPs get through the security group; port 80 is closed and there is no SSH.
2. **Caddy to the portal** on the VM's local port 8000.
3. **The portal starts a child process for each scan**, so a scan cannot block the web server.
4. **The Antares client** sends 5 samples to the SageMaker endpoint through a local relay (`foundry_poc/sagemaker_proxy.py`) that translates the request format the endpoint expects.
5. **Foundry's detector and triager** call Claude Opus 5.5 on Bedrock through the instance role.
6. **Results, proofs and rules** are written to S3, so nothing is lost when the VM is replaced.
7. **GitHub is only called outbound** (clone, poll pull requests and the default branch, post comments and statuses, push fixes). The host cannot receive webhooks because 443 only accepts two IPs, so it polls every 45 seconds.
8. **The fixer, the PR reviewer, and the proof's assistants** also call Bedrock.

There is **no Docker** on the VM. The portal and Caddy are systemd services, and the Foundry roles are Python
modules run as a short-lived child process per scan. The one container is the AWS-managed inference container
that SageMaker uses to serve Antares.

**Inside one scan**

```mermaid
flowchart LR
  REQ["Request<br/>one CWE + repo copy"] --> ANTA["Antares x5<br/>rank files by votes"]
  ANTA --> SCOPE["Scope<br/>shortlist, then its directory"]
  SCOPE --> IDX["Indexer<br/>function-level units"]
  IDX --> DET["Detector<br/>Opus 5.5, candidates"]
  DET --> TRI["Triager + evidence gate<br/>quoted line must exist"]
  TRI --> REP["Reporter<br/>fingerprint, severity"]
  ORC["Orchestrator + Coverage-Guide<br/>token budget, stop rule, dedup, provenance"] -.-> IDX & DET & TRI & REP
  TRI -->|"no rule covers it"| GAP["Rule-gap log"] --> SYN2["Synthesizer"] --> PACK[("Rule pack in S3<br/>CodeGuard .mdc + Foundry .yaml")]
```

**The GitHub loop**

```mermaid
flowchart LR
  T["Starts an assessment:<br/>schedule due, main changed,<br/>Assess now, Run full cycle"] --> A["Assess<br/>Antares ranks, Foundry verifies,<br/>one scan per CWE"]
  A --> V["Verdict<br/>confirmed findings,<br/>quoted lines"]
  V --> F["Fix and push<br/>Opus 5.5 + CodeGuard rules,<br/>one commit per file"]
  F --> M["Main moves<br/>seen within 45 s"]
  M -->|"assess again: After a fix"| A
  PRQ["Pull request opened or updated"] --> RV["PR reviewer<br/>changed lines only"] --> CM["Comments + status<br/>one-click suggestions"] --> DV["Developer commits"] --> RV
```

### Foundry roles: 8 core and 5 extensions

The Foundry Security Spec defines eight core roles and five extensions. This platform implements five of the
eight and none of the extensions, a deliberate cut described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

| Role | In this platform | Runs as |
|------|------------------|---------|
| Orchestrator | built | Python in the child process |
| Coverage-Guide | merged into the Orchestrator | the coverage-and-yield stop rule |
| Indexer | built | Python `ast`, no model; Python code only |
| Detector | built, rule sweep and exploratory merged | Opus 5.5 |
| Triager | built, with the evidence gate | Opus 5.5 plus a deterministic check |
| Reporter | built | Python |
| Cartographer | not built | no shared threat map |
| Validator | not built | no sandbox, so no exploit reproduction |
| Deep-Tester, Variant-Hunter, Attack-Mapper | not built | none |
| Remediator | outside Foundry | the portal's Fixer |
| Self-Improver | outside Foundry | the rule-gap log plus the Synthesizer |

Findings therefore stop at **true-positive** or **needs-review**, each backed by a quoted line of code. No exploit is run,
so describe the result as evidence-gated static verification, not exploit simulation.

### What is stored in S3

```
tenants/<id>/
  repos/<repo>/meta.json      repository record
  github/<repo>.json          link, token, schedule, history
  runs/<scan>.json            ranked files, findings, file snapshots
  proofs/<proof>.json         A/B counts, original vs fixed
  reviews/<repo>/             pull request reviews
  rules/codeguard|foundry/    learned rules
config/users.json             accounts and tenants
caddy/                        certificate backup
app/foundry-demo-app.tgz      the deployed application
models/antares-1b/            Antares model weights
```

### Security boundaries

- **Inbound:** only port 443 from named IPs. GitHub never calls in.
- **Who sees what:** the customer comes from a signed, HttpOnly, SameSite cookie, never from a request field. The operator sees every customer. Passwords are salted PBKDF2 hashes.
- **Secrets:** a GitHub token stays server-side in the customer's S3 prefix, is never sent to the browser, and reaches git through the environment, not the command line.
- **AWS access:** one instance role limited to Bedrock invoke, the SageMaker endpoint and the bucket. [`aws/iam-policy-foundry-demo-deployer.json`](aws/iam-policy-foundry-demo-deployer.json) is a least-privilege policy for the deploy scripts.
- **Untrusted input:** repositories come only from allow-listed hosts, ZIPs are checked for path traversal and size, and pull request text reaches a model that has no tools. A finding needs a quoted line that exists.
- **Isolation is in the application,** inside one shared process. It is not separate infrastructure per customer.

### Limits to state plainly

- One VM runs the portal, the poller and every scan, one scan at a time. Replacing the VM stops a scan that is running.
- Foundry verification and the automatic fix are **Python only**. Pull request review works for any language.
- Results vary a little between runs, so a repeat assessment can add or drop a finding.
- A fix is committed straight to the default branch with no pull request. Branch protection will refuse it.
- A scheduled re-assessment re-checks the same commit and spends model tokens each time; turn the schedule off when you are not demoing.
- The CodeGuard proof is small (a handful of runs per arm). It shows a mechanism, not a statistic, and newer assistants often write safe code with no rules at all.

### Deploy it

Full runbook: **[docs/AWS-DEMO.md](docs/AWS-DEMO.md)**. The offering and the Cisco open-source landscape around it: **[docs/MSSP-OFFERING.md](docs/MSSP-OFFERING.md)**.

```bash
aws/01_bootstrap.sh                          # S3 bucket (private, encrypted, versioned) + SageMaker role
HF_TOKEN=... aws/02_upload_weights.sh        # Antares weights from Hugging Face to S3
python aws/03_deploy_endpoint.py --smoke     # SageMaker endpoint (waits until InService)
aws/04_sync_rules.sh                         # rules to S3
bash scripts/fetch_codeguard.sh              # CodeGuard core rules (vendor/, not committed)
DEMO_DOMAIN=foundry.example.com DEMO_ALLOWED_CIDRS=203.0.113.7/32 aws/05_deploy_demo_host.sh
python scripts/seed_demo_tenants.py          # operator + demo customers (passwords go to .antares/, not git)
python scripts/add_tenant.py <id> "<Name>" "<Industry>"   # add one more customer
aws/teardown.sh                              # delete every foundry-demo-* resource
```

The SageMaker endpoint bills by the hour while it is in service. Run `aws/teardown.sh` when you are finished.

## The demonstrations

**Governance thesis (Langflow).** The PoC evaluates the **entire Langflow v1 API
surface** (289 function-level units, 25 modules). Foundry surfaces roughly **2x the
confirmed findings** of a fair baseline agent (same model, same code, disciplined
prompt) at ~10x the token cost. Two runs collapse to the same distinct fingerprints
instead of producing two unrelated walls of text. The difference is not insight; it
is governance.

**Second codebase (MLflow).** To check that Foundry isn't tailored to Langflow, we
ran it on MLflow v2.9.0, a different and larger project (830 functions, about 3x
Langflow's 289). We only changed the config file to point to the new repo, but the engine code stayed the same. The evidence gate, the declared stop under the token cap, and the per-finding
audit trail all behaved the same way.

**Antares integration (PyGoat).** The end-to-end proof of Antares + Foundry
_localize_: Antares identifies the file affected by CWE-78 (shell injection) in
22 seconds at zero cost (local model). Foundry then runs all 13 rules on the
narrowed scope, finding 23 true-positives — including the targeted CWE-78 plus
adjacent weaknesses in the same area — using 30% fewer tokens than a full sweep.

**Prevention experiment (CodeGuard).** A blind A/B test of whether the rules change
what an AI agent writes. Across 72 agent sessions, the agent wrote the target
weakness 5 times out of 24 with no rules and 4 out of 24 with CodeGuard's core
rules, but **0 out of 24** with the rules Foundry synthesized added. See
[PREVENTION.md](docs/PREVENTION.md).

Numbers and methodology: **[RESULTS.md](docs/RESULTS.md)** and
**[METHODOLOGY.md](docs/METHODOLOGY.md)**.

## Documentation

| Doc | What it covers |
|-----|----------------|
| [VALUE.md](docs/VALUE.md) | The full governance thesis, the six properties, and the flywheel |
| [METHODOLOGY.md](docs/METHODOLOGY.md) | Experiment design, the fair baseline, pre-registered metrics |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | How Foundry roles map to the code |
| [CUSTOMIZATION.md](docs/CUSTOMIZATION.md) | How `config.yaml` and `rules/` are your customized spec |
| [WALKTHROUGH.md](docs/WALKTHROUGH.md) | Step-by-step run instructions |
| [RESULTS.md](docs/RESULTS.md) | Numbers from the real runs (Langflow, MLflow, PyGoat) |
| [BUILD-YOUR-OWN.md](docs/BUILD-YOUR-OWN.md) | Take it to your own repo |
| [LOCALIZER.md](docs/LOCALIZER.md) | Antares integration for advisory-driven scope |
| [CODEGUARD.md](docs/CODEGUARD.md) | CodeGuard integration for prevention-at-the-keystroke |
| [PREVENTION.md](docs/PREVENTION.md) | Controlled A/B test: do the synthesized rules change what an AI agent writes? |
| [AWS-DEMO.md](docs/AWS-DEMO.md) | Run Antares, Foundry and CodeGuard on your own AWS account; the multi-tenant portal and the GitHub flow |
| [MSSP-OFFERING.md](docs/MSSP-OFFERING.md) | The managed-service offering, the proof, and the Cisco open-source landscape |
| [architecture.html](docs/architecture.html) | Detailed architecture diagrams of the platform (open in a browser) |

## Quickstart

```bash
git clone https://github.com/juliogomez/foundry.git && cd foundry

python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Fetch targets (all, or specify one: langflow, mlflow, pygoat, etc.)
bash scripts/fetch_target.sh langflow

# Offline smoke test (no key, no spend)
FOUNDRY_LLM=mock python -m foundry_poc.cli run --limit 10

# Real run (uses your Cursor license)
export CURSOR_API_KEY=...
python -m foundry_poc.cli run
python -m foundry_poc.cli baseline
python -m foundry_poc.cli score --foundry out/foundry-<run>.json \
                                --baseline out/baseline-<run>.json

# Close the flywheel: generate CodeGuard prevention rules from detected gaps
python -m foundry_poc.cli synthesize

# Antares integration demo (requires Antares CLI + mlx-lm server)
bash scripts/fetch_target.sh pygoat
python -m foundry_poc.cli --config config-pygoat.yaml localize --cwe CWE-78

# Prevention experiment: measure whether the rules change what an agent writes
bash scripts/fetch_codeguard.sh
python -m foundry_poc.cli prevention --reps 2
```

## What is inside the repo

| Path | What it is |
|------|------------|
| `foundry_poc/` | Implementation of the Foundry roles (Indexer, Detector, Triager, Reporter, Orchestrator) plus store, provenance, budget, and evidence gate. |
| `rules/` | CodeGuard detection rules (YAML patterns the LLM evaluates). |
| `config.yaml` | The customized spec for the wide Langflow run (289 units). See [CUSTOMIZATION.md](docs/CUSTOMIZATION.md). |
| `config-narrow.yaml` | A 12-module Langflow scale contrast (107 units). |
| `config-mlflow.yaml` | Full-scope MLflow v2.9.0 (830 units). |
| `config-pygoat.yaml` | PyGoat (OWASP) for the Antares integration demo (180 units). |
| `config-localize-example.yaml` | Antares-localized runs template. See [LOCALIZER.md](docs/LOCALIZER.md). |
| `scripts/fetch_target.sh` | Downloads evaluation targets at pinned revisions (Langflow, MLflow, PyGoat, and others). |
| `examples/synthesized/` | CodeGuard prevention rules generated by `synthesize` from the real Langflow and MLflow rule-gaps. |
| `experiments/prevention/` | Task set for the prevention experiment. See [PREVENTION.md](docs/PREVENTION.md). |
| `scripts/fetch_codeguard.sh` | Downloads and checksum-verifies the pinned Project CodeGuard release into `vendor/` (not committed). |
| `demo_app/` | The managed-service portal: FastAPI app, single-page UI, GitHub integration (`gh.py`), multi-tenant service layer. |
| `aws/` | Build and deploy scripts for the AWS demo (S3, SageMaker endpoint, EC2 host, teardown) and the least-privilege IAM policy. |
| `samples/` | Intentionally vulnerable sample code used by the portal's sample repositories (`payments-api`, `meridian-bad`). |
| `scripts/seed_demo_tenants.py`, `scripts/add_tenant.py` | Create the operator and customer logins. |
| `docs/` | All documentation (see table above). |
| `out/`, `out-mlflow/`, `out-pygoat/` | Generated artifacts: findings, provenance, rule-gaps, comparisons (per target). |
| `out-prevention/` | Prevention experiment artifacts: trials, generated code, blind judge inputs, judge run, results. |

## The backend

LLM calls go through the **Cursor SDK** using your Cursor plan. You
authenticate with a CURSOR_API_KEY from Cursor Dashboard. No secrets are written to
disk. Without a key, everything works in "FOUNDRY_LLM=mock" mode for offline
validation.

## A note about honesty

The baseline receives the same model with a disciplined prompt that asks for the same
rigor. I do not weaken it on purpose. Whatever the run produces is what the docs
report, including where the harness did not help. See
[METHODOLOGY.md](docs/METHODOLOGY.md).
