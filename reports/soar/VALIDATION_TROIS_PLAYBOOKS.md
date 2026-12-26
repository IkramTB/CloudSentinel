# Validation de trois playbooks · 26 décembre 2026

| Playbook | Déclencheur et décision | Résultat et niveau de preuve |
|---|---|---|
| auth-failures | Windows #1932, CS-AUTH-001, cinq événements, risque 79,5/100. Incident automatique 7d30dbaa3e784d3f989f7d0a7bd89b31, approbateur distinct | Simulation sans action externe, clôture selon le relevé fourni dans la mission. Date et journal de cet incident non revérifiés dans la base principale. |
| s3-lab-remediation | Incident 15d93a6c7703432c8e84d9dfa3d142d4 et décision indépendante selon le relevé. Approbation 174afc1ea13847f696d3a42baddf913a, exécution 85ada98eaa0e47f58b7294d5302242ec | SUCCEEDED sur cloudsentinel-lab-soar-remediation. Le JSON local remediation-174afc1ea13847f696d3a42baddf913a.json confirme deux actions Moto, politique retirée et quatre protections passées de false à true. validation-remediation-cspm.json montre FAIL à 16 h 33 puis PASS à 16 h 50 UTC le 26/12. Aucun rejeu. |
| ioc-review | Détection FIM synthétique enrichie avec un IOC local malveillant et un contexte ML. Création unique, bonus TI 20, TRIAGED puis IN_PROGRESS, justification et décision distincte | Test isolé [test_ioc_workflow.py](../../backend/tests/test_ioc_workflow.py) réussi en 9,47 s après correction de la lecture du rapport. SIMULATED, zéro action externe. |

Le test TI appelle FastAPI avec deux comptes administrateurs temporaires. Le second examen identifie un doublon. Simulation prématurée et rejeu donnent 409, autoapprobation 403, décision indépendante 200. Une seule exécution est relue dans le rapport. Une autre connexion SQLite retrouve approval.requested, approval.approved et approval.simulated. Ce contrôle ne mesure ni un redémarrage ni un confinement réel.

Les neuf entrées de playbooks.py ont été examinées. Les autres ciblent la posture IAM, le ML, le registre Windows, les groupes de sécurité, l’exposition S3 et les modifications IAM. security-group nécessite CS-CSPM-EC2-01 ou 02. Un événement ACT-015 seul ne suffit pas. Le contexte TI reproductible permet de tester le cycle sans toucher aux actifs. Les JSON et les données d’incident restent locaux.

## Rejeu indépendant du parcours Windows

Le 26/12, [test_auth_workflow.py](../../backend/tests/test_auth_workflow.py) a réussi en 13,14 s. Quatre événements synthétiques 4625 ne déclenchent rien. Cinq donnent une détection CS-AUTH-001, 79,5/100 après calcul et cinq liens persistés. L’examen ciblé crée un incident. Après triage et investigation, l’autoapprobation est rejetée (403), le second administrateur approuve (200), la simulation ne produit aucune action externe et le rejeu est refusé (409). Le rapport relu contient une exécution et l’état CLOSED. Il s’agit d’un nouveau dossier temporaire indépendant de #1932.
