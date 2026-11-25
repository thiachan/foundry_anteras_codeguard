# Packaging Foundry + Antares + CodeGuard as a managed service

## The offer in one sentence
**Advisory-driven code exposure response:** when a new weakness or advisory lands, the MSSP tells each
managed customer *which of their repositories are exposed, with evidence*, in minutes, and (optionally)
stops their AI coding assistants from writing it again.

| Step | Component | What the customer gets | Where it runs |
|---|---|---|---|
| Rank | Antares-1B (open weights) | Ranked shortlist of files likely to hold the weakness | MSSP's SageMaker endpoint; code never leaves the MSSP account |
| Verify | Foundry (Foundry Security Spec PoC) | Findings that each quote the vulnerable line | Amazon Bedrock |
| Prevent | CodeGuard rules + Foundry-learned rules | A per-customer rule pack for AI coding assistants | S3 prefix per customer |
| Prove | `foundry_poc/proof.py` | Blind before/after measurement on the customer's assistant | Bedrock |

## Is CodeGuard worth including? What the evidence says
* The repo's own study (`docs/PREVENTION.md`, 72 agent sessions): no rules 5/24 vulnerable, **generic CodeGuard
  core rules 4/24, rules learned from Foundry findings 0/24**.
* Our live single-shot reproduction (`proof.py`, Bedrock, 6 runs per arm, CWE-346 tasks):

| Assistant | No rules | Generic CodeGuard | Foundry-learned |
|---|---|---|---|
| Claude Sonnet 4.6 | 3/6 | 3/6 | 0/6 |
| Claude Haiku 4.5 | 4/6 | 3/6 | 0/6 |
| Claude Haiku 5.5 | 0/6 | 0/6 | 0/6 |

* Reading: generic rules barely help; **the loop from Foundry findings to rules is what works**, but only for
  weakness classes the assistant actually gets wrong. Today's best models already avoid the classic ones
  (SQL injection, command injection, path traversal). Sell CodeGuard to customers whose developers use
  AI assistants (especially smaller or older models), and prove it with the A/B instead of asserting it.
* Caveats: small N; single-shot generation rather than a full agent harness; proof scenarios are the study's
  prepared tasks (CWE-346, CWE-129), so a customer-specific scenario means authoring a task.

## What else Cisco ships as open source (candidates to widen the offer)
Verified from public sources in Nov 2026; none of the add-ons below are wired into this demo.

| Project | What it is | Possible managed-service line |
|---|---|---|
| [Antares](https://huggingface.co/collections/fdtn-ai/antares) (Jul 2026) | Open-weight 350M/1B models that locate vulnerable files for a CWE; a 3B is announced | Exposure response (in this demo) |
| [Foundry Security Spec](https://www.techzine.eu/news/security/141257/cisco-open-sources-foundry-security-spec-for-ciso-ready-agents/) (open-sourced 2026) | Spec for governed security-testing agents | Verification (PoC in this demo) |
| [Project CodeGuard](https://github.com/project-codeguard/rules) (Oct 2025; donated to [CoSAI](https://www.coalitionforsecureai.org/cisco-donates-project-codeguard-to-cosai/) Feb 2026) | Model-agnostic secure-coding rules/skills for AI coding agents | Rule packs and proof (in this demo) |
| [Foundation-sec-8B, Instruct, Reasoning](https://blogs.cisco.com/security/foundation-sec-8b-reasoning-first-open-weight-security-reasoning-model) | Open-weight security LLMs for alert triage, MITRE mapping, investigation summaries | SOC triage assistant |
| [AI BOM](https://github.com/cisco-ai-defense/aibom) | Inventory of AI components in code, containers and cloud | AI asset inventory |
| [MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner), Skill Scanner, A2A Scanner ([AI Defense open source](https://cisco-ai-defense.github.io/)) | Scan MCP servers, agent skills and agent cards | AI-agent security checks |
| DefenseClaw (RSAC 2026) | Bundles Skill Scanner, MCP Scanner, AI BOM and CodeGuard for agent governance | "Secure AI development" bundle |
| [Snort 3, ClamAV](https://www.snort.org/) (Talos) | Open-source network IPS and antivirus | Managed network/endpoint detection |

**Suggested bundle:** *Secure AI-era software delivery* = Antares + Foundry (find and verify) + CodeGuard
(prevent) + AI BOM and the MCP/Skill scanners (know and govern the AI components). This is why CodeGuard
belongs: it is the prevention layer of an AI-development offer, not an add-on to scanning.

## Cross-sell and upsell
* **Existing managed customers:** extend vulnerability management with "are we exposed to this advisory?" for code.
* **Prospects:** fixed-fee pilot: last 5 advisories against 3 repos, delivered as an exposure report.
* **Upsell:** continuous scans from advisory feeds, tickets and fix PRs, CodeGuard packs for AI-assisted teams.

## Value metrics to show customers
Time to answer "are we exposed" (minutes), scope reduction (e.g. 13 of 360 units), findings with quoted
evidence, cost per repository in tokens, and the proof table above.

## Honest limits
Antares is a prioritiser (file-level F1 about 0.21), not a scanner; Foundry verification in this PoC is
Python-only; demo multi-tenancy is application-level (per-tenant S3 prefixes and working directories),
not a hard isolation boundary; repositories are public Git or ZIP only.
