# CloudSentinel - Validation Infrastructure as Code

Date : 26 décembre 2026

## 1. Objectif

Automatiser le provisionnement reproductible d'une
infrastructure Cloud simulee avec Ansible, puis integrer
ses ressources dans CloudSentinel.

## 2. Technologies

- Ansible Core 2.19.15
- Python 3.12
- SDK boto3
- Moto Server : http://127.0.0.1:4566
- FastAPI
- SQLite
- React
- Git

## 3. Fichiers sources

Infrastructure : infrastructure/ansible/moto-lab/

- inventory.ini : inventaire local
- ansible.cfg : configuration Ansible
- playbook.yml : orchestration du provisionnement
- provision.py : creation et validation des ressources

Ansible utilise son environnement Python independant
sur D:/CloudSentinel-tools/ansible-core.

## 4. Ressources provisionnees

| Ressource | Quantite |
|---|---:|
| VPC 10.77.0.0/16 | 1 |
| Sous-reseau 10.77.1.0/24 | 1 |
| Groupe de securite sans regle entrante | 1 |
| Instances EC2 simulees | 2 |
| Bucket S3 | 1 |
| Utilisateur IAM | 1 |
| Total des ressources principales | 7 |

Le bucket dispose du chiffrement AES256, du versionnement
et des quatre protections de blocage public.

L'utilisateur IAM ne dispose pas de cle d'acces ni de
politique de permissions attachee.

## 5. Validation Ansible

- Syntaxe Python : OK
- Syntaxe Ansible : OK
- Deploiement a blanc : OK
- Premier deploiement : changed=1, failed=0
- Deuxieme deploiement : changed=0, failed=0
- Verification de l'idempotence : OK

Le nombre changed correspond aux taches Ansible modifiees,
et non au nombre de ressources creees.

## 6. Integration CloudSentinel

Cinq ressources principales inventoriees directement :

- 1 utilisateur IAM
- 1 bucket S3
- 2 instances EC2
- 1 groupe de securite

| Collecte | Service | Etat | Actifs modifies | Constats |
|---|---|---|---:|---:|
| 17 | IAM | OK | 1 | 7 |
| 18 | S3 | Partial | 1 | 20 |
| 19 | EC2 | OK | 6 | 16 |

Total : 8 changements d'actifs et 43 observations ajoutees.

## 7. Posture globale

- Actifs inventories : 28
- Constats courants : 57
- PASS : 32
- FAIL : 23
- UNKNOWN : 2
- Conformite sur les resultats connus : 58,18 %

## 8. Securite

- Aucun appel AWS reel.
- Connecteur limite au simulateur local.
- Verification de l'identite Moto.
- Ressources dediees au prefixe cloudsentinel-iac-.
- Refus des configurations incompatibles.
- Aucune suppression des ressources existantes.
- Sauvegarde SQLite avant integration.

## 9. Limites

- Infrastructure simulee, non hebergee sur AWS reel.
- Les instances Moto ne sont pas des machines virtuelles actives.
- VPC et sous-reseau verifies par Ansible, mais leur
  inventaire specifique dans CloudSentinel n'est pas valide.
- Kubernetes et RDS non deployes dans ce bloc.
- Collecte S3 partielle : get_bucket_encryption_unavailable.
- Certains controles CSPM restent FAIL ou UNKNOWN.
- Certains libelles de justification doivent etre harmonises.
- Pas de correction automatique des configurations divergentes.
- La conformite globale ne constitue pas une certification.

## 10. Preuves

Dossier : reports/validation-ansible-NNe8bm/

- deploiement.txt
- idempotence.txt
- collecte-cspm-20261226_185703.json

Captures du dashboard : inventaire IAM, S3, EC2,
posture globale et historique des collectes.
