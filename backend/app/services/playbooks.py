"""Catalogue déclaratif embarqué, sans interpréteur ni connecteur externe."""
from typing import Literal
from pydantic import BaseModel, Field


class Playbook(BaseModel, frozen=True, extra="forbid"):
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{2,48}$")
    name: str = Field(min_length=1, max_length=100)
    version: int = Field(ge=1)
    source: Literal["wazuh", "cloud", "ml", "ti"]
    selectors: tuple[str, ...] = Field(min_length=1, max_length=10)
    evidence: Literal["rule", "posture", "context"]
    steps: tuple[str, ...] = Field(min_length=1, max_length=8)
    risk: Literal["review", "sensitive"] = "sensitive"
    approval_required: Literal[True] = True
    expected: str = "Recommandation de réponse consignée"
    limit: str = "Simulation locale ; aucun changement externe"


CATALOG = {item.id: item for item in (
    Playbook(id="iam-posture", name="Politique IAM sans restriction", version=1, source="cloud",
             selectors=("CS-CSPM-IAM-03",), evidence="posture",
             steps=("Vérifier les rattachements et les conditions", "Proposer des droits minimaux et un retour arrière")),
    Playbook(id="ioc-review", name="IOC classé malveillant", version=1, source="ti",
             selectors=("malicious",), evidence="context",
             steps=("Confirmer l’indicateur, sa provenance et sa validité avec un analyste",
                    "Notifier l’administration et vérifier les actifs concernés",
                    "Simuler un confinement temporaire en laboratoire après validation",
                    "Documenter la levée du confinement et vérifier le retour au service")),
    Playbook(id="ml-review", name="Anomalie comportementale ML", version=1, source="ml",
             selectors=("IF-v1",), evidence="context", risk="review",
             steps=("Comparer la fenêtre aux habitudes de l’agent", "Vérifier les événements et changements planifiés",
                    "Notifier le SOC et recommander une investigation sans blocage automatique")),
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


# Remediation effective distincte des simulations existantes.
CATALOG["s3-lab-remediation"] = Playbook(
    id="s3-lab-remediation",
    name="Remediation S3 - laboratoire Moto",
    version=1,
    source="cloud",
    selectors=("CS-CSPM-S3-01",),
    evidence="posture",
    risk="sensitive",
    steps=(
        "Verifier la ressource et la configuration initiale",
        "Obtenir une approbation independante",
        "Activer les quatre protections publiques S3",
        "Retirer la politique publique de demonstration",
        "Verifier et journaliser la configuration finale",
    ),
    expected="Correction S3 verifiee dans Moto",
    limit="Moto loopback et bucket dedie uniquement",
)
