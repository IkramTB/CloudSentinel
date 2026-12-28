"""Correspondances MITRE ATT&CK indicatives pour le catalogue Cloud.

Aucune influence sur le score, les seuils ou la decision de detection.
Une association n'est pas la preuve d'une attaque reussie.
"""
from typing import Optional

MITRE_MAPPING_VERSION = 'cloudsentinel-mitre-2026-12-27'
TECHNIQUES = {'T1098.003': ('Additional Cloud Roles', ('Persistence', 'Privilege Escalation')), 'T1136.003': ('Cloud Account', ('Persistence',)), 'T1098.001': ('Additional Cloud Credentials', ('Persistence', 'Privilege Escalation')), 'T1087.004': ('Cloud Account', ('Discovery',)), 'T1530': ('Data from Cloud Storage', ('Collection',)), 'T1685.002': ('Disable or Modify Cloud Log', ('Defense Impairment',)), 'T1578.002': ('Create Cloud Instance', ('Defense Impairment',)), 'T1686.001': ('Cloud Firewall', ('Defense Impairment',)), 'T1110': ('Brute Force', ('Credential Access',))}
RULE_TECHNIQUES = {'CS-CLOUD-ACT-002': 'T1098.003', 'CS-CLOUD-ACT-003': 'T1098.003', 'CS-CLOUD-ACT-004': 'T1136.003', 'CS-CLOUD-ACT-005': 'T1098.001', 'CS-CLOUD-ACT-006': 'T1098.003', 'CS-CLOUD-ACT-007': 'T1098.003', 'CS-CLOUD-ACT-008': 'T1098.003', 'CS-CLOUD-ACT-009': 'T1087.004', 'CS-CLOUD-ACT-010': 'T1087.004', 'CS-CLOUD-ACT-011': 'T1530', 'CS-CLOUD-ACT-012': 'T1685.002', 'CS-CLOUD-ACT-013': 'T1685.002', 'CS-CLOUD-ACT-014': 'T1578.002', 'CS-CLOUD-ACT-015': 'T1686.001', 'CS-CLOUD-ACT-017': 'T1110'}


def mitre_reference(rule_id: Optional[str]):
    technique = RULE_TECHNIQUES.get(rule_id)
    if technique is None:
        return None
    name, tactics = TECHNIQUES[technique]
    return {
        "technique_id": technique,
        "technique_name": name,
        "tactics": list(tactics),
        "mapping_version": MITRE_MAPPING_VERSION,
        "url": "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/",
    }


def with_mitre_reference(item):
    """Projection en lecture: ne modifie jamais le payload historique."""
    payload = item.get("payload")
    signature = payload.get("signature") if isinstance(payload, dict) else None
    rule_id = signature[0] if isinstance(signature, (list, tuple)) and signature else None
    reference = mitre_reference(rule_id) if isinstance(rule_id, str) else None
    return {**item, "mitre_reference": reference}
