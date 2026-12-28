"""Couverture des associations MITRE configurees, hors historique."""
import re

from app.services import advanced_detection as advanced
from app.services.advanced_mitre import MITRE_MAPPING_VERSION, mitre_reference
from app.services.detection_engine.rule_engine import RuleEngine


def catalog_coverage():
    groups = {source: [] for source in ("wazuh", "aws", "kubernetes")}
    seen = set()

    def add(source, rule_id, reference):
        if rule_id in seen:
            raise ValueError("Identifiant de regle duplique : " + rule_id)
        seen.add(rule_id)
        technique = reference.get("technique_id") if isinstance(reference, dict) else None
        if not isinstance(technique, str) or not re.fullmatch(r"T[0-9]{4}(\.[0-9]{3})?", technique):
            technique = None
        groups[source].append({"rule_id": rule_id, "technique": technique})

    for rule in RuleEngine().get_enabled_rules():
        add("wazuh", rule["id"], rule.get("mitre"))

    for signatures in (advanced.SIGNATURES, advanced.CONTEXTUAL_SIGNATURES):
        for (service, _), (rule_id, _) in signatures.items():
            source = "kubernetes" if service == "kubernetes" else "aws"
            add(source, rule_id, mitre_reference(rule_id))

    for source, rules in (
        ("aws", (advanced.AUTH_FAILURE_SIGNATURE, advanced.AUTH_REPEAT_SIGNATURE)),
        ("kubernetes", (advanced.KUBE_FAILURE_SIGNATURE, advanced.KUBE_REPEAT_SIGNATURE)),
    ):
        for rule_id, _ in rules:
            add(source, rule_id, mitre_reference(rule_id))

    sources = []
    for source, rules in groups.items():
        sources.append({
            "source": source,
            "total_rules": len(rules),
            "mapped_rules": sum(row["technique"] is not None for row in rules),
            "techniques": sorted({row["technique"] for row in rules if row["technique"]}),
            "rules": sorted(rules, key=lambda row: row["rule_id"]),
        })
    total = sum(s["total_rules"] for s in sources)
    mapped = sum(s["mapped_rules"] for s in sources)
    return {
        "kind": "configured_detection_rules",
        "mapping_version": MITRE_MAPPING_VERSION,
        "total_rules": total,
        "mapped_rules": mapped,
        "unmapped_rules": total - mapped,
        "techniques": sorted({technique for s in sources for technique in s["techniques"]}),
        "coverage_rate": mapped / total if total else None,
        "sources": sources,
    }
