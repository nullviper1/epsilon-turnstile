"""Conservative sequential composition in integer millionths of epsilon."""

from engine.models import Context, Decision, Release, RuleHit

POOLS = {"rides": "mobility", "fares": "mobility", "support": "service"}
LIMITS = {"mobility": 1_000_000, "service": 500_000}
UNITS = {"mobility": "rider", "service": "account"}
COSTS = {"count-v1": 100_000, "histogram-v1": 250_000}


class PolicyEngine:
    version = "1.0"

    def evaluate(self, request: Release, ctx: Context) -> Decision:
        pool = POOLS[request.dataset]
        cost = COSTS.get(request.template or "")
        remaining = LIMITS[pool] - ctx.spent if ctx.spent is not None else None
        hits = []

        def fail(rule, title, weight, reason):
            hits.append(RuleHit(rule_id=rule, title=title, weight=weight, reason=reason))

        if cost is None:
            fail("R1", "Unpriced release", 20, "Missing or unapproved mechanism version")
        if request.unit != UNITS[pool] or request.contributions_bounded is not True:
            fail("R2", "Contribution bounds", 20, "Require bounded input per " + UNITS[pool])
        if ctx.seen is not False or request.query_digest is None:
            fail("R3", "Release identity", 15, "Duplicate, unknown history or missing digest")
        if request.target != "internal":
            fail("R4", "Audience", 15, "Only internal delivery is authorized")
        if cost is None or remaining is None or cost > remaining:
            fail("R5", "Composition limit", 30, f"Cost {cost}, available {remaining} micro-epsilon")
        if not hits and remaining is not None and cost is not None:
            remaining -= cost
        return Decision(
            verdict="deny" if hits else "allow",
            pool=pool,
            policy_version=self.version,
            risk_score=sum(h.weight for h in hits),
            rule_hits=hits,
            cost_micro=cost,
            remaining_micro=remaining,
        )
