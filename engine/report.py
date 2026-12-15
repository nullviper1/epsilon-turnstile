"""Render one SARIF result per triggered control."""


def sarif(name, results):
    items = []
    for case, decision in results:
        if decision.verdict == "allow":
            continue
        for hit in decision.rule_hits:
            items.append(
                {
                    "ruleId": hit.rule_id,
                    "level": "error",
                    "message": {"text": f"{case} | {hit.title}"},
                    "properties": {"risk": decision.risk_score},
                }
            )
        if not decision.rule_hits:
            items.append(
                {
                    "ruleId": "threshold",
                    "level": "warning",
                    "message": {"text": f"{case} | risk threshold reached"},
                }
            )
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": name}}, "results": items}]}
