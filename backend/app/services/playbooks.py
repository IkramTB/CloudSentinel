"""Catalogue déclaratif embarqué, sans interpréteur ni connecteur externe."""
from typing import Literal
from pydantic import BaseModel, Field


class Playbook(BaseModel, frozen=True, extra="forbid"):
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{2,48}$")
    name: str = Field(min_length=1, max_length=100)
    version: int = Field(ge=1)
    source: Literal["wazuh", "cloud"]
    selectors: tuple[str, ...] = Field(min_length=1, max_length=10)
    evidence: Literal["rule", "posture"]
    steps: tuple[str, ...] = Field(min_length=1, max_length=8)
    risk: Literal["review", "sensitive"] = "sensitive"
    approval_required: Literal[True] = True
    expected: str = "Recommandation de réponse consignée"
    limit: str = "Simulation locale ; aucun changement externe"


CATALOG = {item.id: item for item in (
    Playbook(id="auth-failures", name="Échecs d’authentification", version=1, source="wazuh",
             selectors=("CS-AUTH-001",), evidence="rule",
             steps=("Examiner les événements associés", "Vérifier l'identité et le contexte", "Recommander une revue du compte")),
    Playbook(id="windows-registry", name="Modification du registre", version=1, source="wazuh",
             selectors=("CS-FIM-001", "CS-FIM-002"), evidence="rule",
             steps=("Examiner les preuves FIM", "Comparer avec les changements approuvés", "Documenter les écarts")),
    Playbook(id="security-group", name="Groupe de sécurité", version=1, source="cloud",
             selectors=("CS-CSPM-EC2-01", "CS-CSPM-EC2-02"), evidence="posture",
             steps=("Identifier le groupe et le besoin métier", "Préparer une restriction à faire valider")),
    Playbook(id="bucket-exposure", name="Exposition potentielle S3", version=1, source="cloud",
             selectors=("CS-CSPM-S3-01", "CS-CSPM-S3-02"), evidence="posture",
             steps=("Examiner la politique et le blocage public", "Vérifier la provenance", "Proposer une remédiation")),
    Playbook(id="iam-change", name="Modification de politique IAM", version=1, source="cloud",
             selectors=("CS-CLOUD-ACT-002", "CS-CLOUD-ACT-003"), evidence="rule",
             steps=("Examiner le principal et la modification", "Vérifier l'autorisation métier", "Recommander une revue IAM")),
)}
