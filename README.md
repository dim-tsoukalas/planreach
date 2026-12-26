# PlanReach

**Infracost, but for Cloud Network Reachability, Shadowed Firewall Rules & Segmentation Invariants.**

PlanReach is an **offline, deterministic** verification engine for **Terraform & OpenTofu** plans (`terraform show -json`). In under **0.5 seconds**—with **zero AWS credentials** and **zero LLM hallucinations**—it mathematically computes:

1. **Effective Connectivity Diff (Before → After):** Newly opened paths and silently broken paths at both the **Security Group layer** (dual-stack IPv4/IPv6, split equivalent CIDRs like `0.0.0.0/1 + 128.0.0.0/1`, SG-to-SG) and the **Subnet/Route Table/NACL layer** (`subnet:<name>` with longest-prefix IGW/NAT/peering routing + associated NACL forward/return rules).
2. **Ordered NACL Rule Conflicts:** Exact detection of **100% shadowed**, **partially shadowed**, **redundant**, and **duplicate-number** rules using packet-space interval algebra.
3. **Stateless NACL Return-Traffic Traps:** Catches inbound/outbound TCP/UDP allows missing required ephemeral return ports (`1024-65535`) before they drop live traffic.
4. **Terraform SG Footguns:** Flags mixing inline SG blocks with standalone rule resources (silent rule-wipe hazard) and surfaces unresolved external SG IDs explicitly instead of skipping them.
5. **Fail-Closed Segmentation Invariants (`planreach.yaml`):** Assert `unreachable(internet, prod-db:5432)`, `reachable(prod-alb, prod-app:8080)`, or `unreachable(internet, subnet:private_a)` with 3-state semantics (`REACHABLE` / `UNREACHABLE` / `UNKNOWN`, where typos or missing/ambiguous resources always fail closed)—or let **Claude Code / Cursor** self-verify edits via the built-in **MCP server**.

---

## Why Static Linters (Checkov / Trivy) Aren't Enough

Static IaC scanners inspect one resource at a time (`is port 22 open to 0.0.0.0/0?`). They give a **100% green checkmark** when a human or AI coding agent:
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
        uses: dim-tsoukalas/planreach@v0.1.3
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

## Modeling Scope & Current Boundaries (v0.1.3)

PlanReach is intentionally explicit about what is mathematically verified today versus what is out of scope:

| Capability | Status (v0.1.3) | Details |
| :--- | :---: | :--- |
| **Security Group ingress/egress** | Modeled | Exact IPv4 + IPv6 interval algebra; catches `::/0`, split equivalent CIDRs (`0.0.0.0/1 + 128.0.0.0/1`), partial public CIDRs, SG-to-SG, and `(known after apply)` expression links. |
| **Subnet Route Tables + Associated NACLs** | Modeled | Interval-based longest-prefix routing (including split IGW routes like `0.0.0.0/1 + 128.0.0.0/1`, `nat`, local VPC, peering) + subnet-associated NACL forward/return rules (empty custom NACLs enforce AWS implicit catch-all DENY). |
| **Ordered NACL conflicts & stateless traps** | Modeled | Full/partial shadowing, redundant rules, duplicate rule numbers, and missing ephemeral return ports. |
| **Multi-state plan merging** | Modeled | Order-independent per-plan address namespacing with cross-state AWS ID resolution; ambiguous bare selectors fail closed (`UNKNOWN`). |
| **Fail-closed `UNKNOWN` propagation** | Modeled | 3-state reachability (`REACHABLE`, `UNREACHABLE`, `UNKNOWN`) across endpoints, Terraform `after_unknown` network attributes, and subnets missing modeled route tables. |
| **Workload-to-subnet SG binding** | Not yet | Pure `sg:` invariants evaluate conservatively at the Security Group layer unless you also assert `subnet:<name>` invariants. |
| **Transit Gateway, AWS Network Firewall, live console drift** | Not yet | Offline analysis of Terraform plan JSON only; live AWS API state is never queried. |

---

## PlanReach Team & Compliance Cloud (Early Access — €149/mo)

The core CLI, GitHub Action, and MCP server are **free and open-source (Apache 2.0)**.

Need organization-wide governance across repos? **PlanReach Team Cloud (€149/mo)** adds:
- Centralized segmentation invariants enforced across all GitHub/GitLab repositories
- One-click **SOC 2, ISO 27001 & PCI-DSS** PR network-change verification audit exports
- Cross-state drift & Slack/Teams alerts for newly exposed paths
- Priority support for **GCP, Azure, Palo Alto, Fortinet & Kubernetes NetworkPolicies**

**Interested?** [Join Founding Team Early Access (€149/mo — 50% off for founding teams)](https://dim-tsoukalas.github.io/planreach/#waitlist) or open an issue on [GitHub](https://github.com/dim-tsoukalas/planreach/issues).

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
