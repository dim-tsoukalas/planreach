# PlanReach

**Infracost, but for Cloud Network Reachability, Shadowed Firewall Rules & Segmentation Invariants.**

PlanReach is an **offline, deterministic** verification engine for **Terraform & OpenTofu** plans (`terraform show -json`). Running locally or in CI with **zero AWS credentials** and **zero LLM calls** (reproducible benchmarks in `benchmarks/bench_plans.py`), it computes:

1. **Effective Connectivity Diff (Before → After):** Newly opened paths and silently broken paths at both the **Security Group layer** (dual-stack IPv4/IPv6, split equivalent CIDRs like `0.0.0.0/1 + 128.0.0.0/1`, SG-to-SG) and the **Subnet/Route Table/NACL layer** (`subnet:<name>` with longest-prefix IGW/NAT/peering routing + associated NACL forward/return rules).
2. **Ordered NACL Rule Conflicts:** Exact detection of **100% shadowed**, **partially shadowed**, **redundant**, and **duplicate-number** rules using packet-space interval algebra.
3. **Stateless NACL Return-Traffic Traps:** Catches inbound/outbound TCP/UDP allows missing required ephemeral return ports (`1024-65535`) before they drop live traffic.
4. **Terraform SG Footguns:** Flags mixing inline SG blocks with standalone rule resources (silent rule-wipe hazard) and surfaces unresolved external SG IDs explicitly instead of skipping them.
5. **Fail-Closed Segmentation Invariants (`planreach.yaml`):** Assert `unreachable(internet, prod-db:5432)`, `reachable(prod-alb, prod-app:8080)`, or `unreachable(internet, subnet:private_a)` with 3-state semantics (`REACHABLE` / `UNREACHABLE` / `UNKNOWN`, where typos or missing/ambiguous resources always fail closed)—or let **Claude Code / Cursor** self-verify edits via the built-in **MCP server**.

---

## Why Static Linters (Checkov / Trivy) Aren't Enough

Static IaC scanners inspect one resource at a time (`is port 22 open to 0.0.0.0/0?`). They can pass without warning when a human or AI coding agent:
- Tightens a Security Group and silently breaks `prod-alb -> prod-app:8080`
- Adds a NACL `DENY` rule `#200` that is **completely shadowed** by an earlier `ALLOW` rule `#100`
- Edits a NACL egress rule and forgets ephemeral return ports `1024-65535` (instant outage)
- References external SG IDs via modern `aws_vpc_security_group_ingress_rule` resources

Meanwhile, AWS VPC Reachability Analyzer only inspects *live deployed* resources (too late for PRs), Batfish requires a heavy Java/PyBatfish stack, and enterprise NSPM tools (Tufin, AlgoSec, Forward Networks) cost $20k–$100k+/year.

---

## Quickstart (30 Seconds)

```bash
# Install
pip install planreach

# Generate a standard Terraform plan JSON
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > plan.json

# Run PlanReach offline (zero AWS credentials required)
planreach diff plan.json --invariants planreach.yaml
```

Try it immediately on the included flagship fixture:

```bash
planreach diff examples/ai-agent-alb-outage/plan.json \
  --invariants examples/ai-agent-alb-outage/planreach.yaml \
  --format markdown
```

### Multi-State Terraform Repos
Merge cross-state plans (e.g., `networking/` + `app/`) in a single command:

```bash
planreach diff networking-plan.json app-plan.json --invariants planreach.yaml
```

### Point-to-Point Reachability Query
```bash
planreach check examples/ai-agent-alb-outage/plan.json \
  --from internet \
  --to sg:prod-db \
  --protocol tcp \
  --ports 5432
```

---

## GitHub Actions (Auto-Comment on Pull Requests)

```yaml
name: PlanReach Network Verification
on: [pull_request]

permissions:
  contents: read
  pull-requests: write

jobs:
  verify-network:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Generate Terraform Plan JSON
        run: |
          terraform init
          terraform plan -out=tfplan.binary
          terraform show -json tfplan.binary > plan.json
      - name: Run PlanReach
        uses: dim-tsoukalas/planreach@v0.1.9
        with:
          plan-paths: "plan.json"
          invariants: "planreach.yaml"
          fail-on-high: "true"
```

---

## Built-In MCP Server (Claude Code / Cursor / AI Agents)

Give your AI coding agent deterministic network verification **before** it opens a PR. Add to your `.mcp.json` or Claude Code / Cursor MCP config:

```json
{
  "mcpServers": {
    "planreach": {
      "command": "planreach",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools:
- `verify_terraform_plan(plan_paths, invariants_path?)` — Full connectivity diff, NACL/SG conflict detection, and invariant verification.
- `check_reachability(plan_paths, source, destination, protocol?, ports?)` — Exact allow/block path query with rule-level explanation.

---

## Declarative Invariants (`planreach.yaml`)

```yaml
version: 1
invariants:
  - name: "Production DB never reachable from Internet"
    assert: unreachable
    from: "internet"
    to: "sg:prod-db"
    protocol: tcp
    ports: "5432"
    severity: critical

  - name: "ALB must reach app tier on 8080"
    assert: reachable
    from: "sg:prod-alb"
    to: "sg:prod-app"
    protocol: tcp
    ports: "8080"
    severity: critical

  - name: "No shadowed or contradictory NACL rules"
    assert: no_shadowed_rules
    severity: high

  - name: "No stateless NACL return-port traps"
    assert: no_stateless_traps
    severity: high
```

---

## CLI Exit Codes (CI/CD Integration)

Every CLI exit code is deterministic and centralized with JSON `has_blocking_failures`:

| Command | Exit Code | Meaning |
| :--- | :---: | :--- |
| `planreach diff` | `0` | Passed — no blocking invariant failures (and if `--fail-on-high` is set, no `CRITICAL`/`HIGH` findings or connectivity changes). |
| `planreach diff` | `1` | Failed — at least one blocking invariant failed or evaluated to `UNKNOWN`, or `--fail-on-high` detected a `CRITICAL`/`HIGH` finding or connectivity change. |
| `planreach diff` | `4` | Input/schema error — missing file, invalid/malformed/incomplete (`complete: false`) or errored (`errored: true`) plan JSON, invalid/empty/duplicate-key YAML invariants. |
| `planreach check` | `0` | Path is `REACHABLE`. |
| `planreach check` | `2` | Path is `UNREACHABLE` (blocked). |
| `planreach check` | `3` | Path is `UNKNOWN` (missing/ambiguous endpoint, `after_unknown`, partial ephemeral return ports, or unmodeled routing target). |
| `planreach check` | `4` | Input/schema error — invalid or unreadable Terraform plan JSON. |

---

## Modeling Scope & Current Boundaries (v0.1.9)

PlanReach is intentionally explicit about what is verified within its current AWS VPC model versus what is out of scope:

| Capability | Status (v0.1.9) | Details |
| :--- | :---: | :--- |
| **Security Group ingress/egress** | Modeled | Exact IPv4 + IPv6 interval algebra; catches `::/0`, split equivalent CIDRs (`0.0.0.0/1 + 128.0.0.0/1`), partial public CIDRs, SG-to-SG, and `(known after apply)` expression links. |
| **Subnet Route Tables + Associated & Default NACLs** | Modeled | Interval-based longest-prefix routing (split IGW routes, `nat`, local VPC with more-specific override detection, validated VPC peering) + custom `aws_network_acl` and `aws_default_network_acl` forward/return rules (partial ephemeral return ports fail closed as `UNKNOWN`). |
| **Ordered NACL conflicts & stateless traps** | Modeled | Full/partial shadowing, redundant rules, duplicate rule numbers, and missing ephemeral return ports (`1024-65535`). |
| **Multi-state plan merging** | Modeled | Order-independent per-plan address namespacing with cross-state AWS ID resolution; ambiguous bare selectors fail closed (`UNKNOWN`). |
| **Strict input validation & fail-closed `UNKNOWN`** | Modeled | Rejects malformed, `errored: true`, or `complete: false` plans and duplicate-key/empty YAML invariants; propagates `UNKNOWN` across unresolved targets/associations, `after_unknown` attributes, and unsupported route targets. |
| **Workload-to-subnet SG binding** | Not yet | Pure `sg:` invariants evaluate conservatively at the Security Group layer unless you also assert `subnet:<name>` invariants. |
| **Transit Gateway, AWS Network Firewall, live console drift** | Not yet | Unsupported networking resources are surfaced as findings and fail closed (`UNKNOWN`) on routes targeting them; live AWS API state is never queried. |

### Reproducible Performance Benchmarks

Run `PYTHONPATH=. python3 benchmarks/bench_plans.py` to measure synthetic multi-tier AWS plans on your machine (10 / 50 / 200 SGs with NACLs, subnets, and invariants). On a typical Linux laptop (Python 3.14), median end-to-end analysis runs in ~38 ms (10 SGs), ~174 ms (50 SGs), and ~387 ms (200 SGs).

---

## Roadmap & Feedback

PlanReach is **100% open-source (Apache 2.0)** and currently focused on getting AWS Terraform networking verification right before expanding.

Planned next milestones (prioritized by real user issues):
- Real Terraform-generated multi-module & Terragrunt plan fixtures
- Workload-to-subnet SG bindings (`aws_instance`, `aws_lb`, `aws_db_instance`)
- Transit Gateway & AWS Network Firewall support
- Additional providers based on demand (GCP, Azure, Palo Alto, Fortinet, Kubernetes NetworkPolicies)

**Using PlanReach on a real repo or hit an edge case?** [Open a GitHub issue](https://github.com/dim-tsoukalas/planreach/issues) or [share your stack / feature request](https://dim-tsoukalas.github.io/planreach/#feedback).

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
