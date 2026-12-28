# CloudSentinel - Matrice MITRE ATT&CK Cloud

Validation historique : 26 decembre 2026
Version de correspondance proposée : cloudsentinel-mitre-2026-12-27
Les résultats de la nouvelle recette sont consignés séparément.

## 1. Objectif

Detection des activites Cloud sensibles ou suspectes
a partir des observations AWS CloudTrail.

## 2. Catalogue des regles

| Identifiant | Service | Action | Condition | Technique | Tactique |
|---|---|---|---|---|---|---|
| CS-CLOUD-ACT-001 | s3 | PutBucketPolicy | Operation reussie | Non attribuée (changement de politique seul) | — |
| CS-CLOUD-ACT-002 | iam | AttachRolePolicy | Operation reussie | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) - Additional Cloud Roles | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-003 | iam | PutRolePolicy | Operation reussie | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) - Additional Cloud Roles | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-004 | iam | CreateUser | Operation reussie | [T1136.003](https://attack.mitre.org/techniques/T1136/003/) - Cloud Account | Persistence |
| CS-CLOUD-ACT-005 | iam | CreateAccessKey | Operation reussie | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) - Additional Cloud Credentials | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-006 | iam | AttachUserPolicy | Operation reussie | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) - Additional Cloud Roles | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-007 | iam | PutUserPolicy | Operation reussie | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) - Additional Cloud Roles | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-008 | iam | AddUserToGroup | Operation reussie | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) - Additional Cloud Roles | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-009 | iam | ListUsers | 5 appels reussis en 300 secondes | [T1087.004](https://attack.mitre.org/techniques/T1087/004/) - Account Discovery - Cloud Account | Discovery |
| CS-CLOUD-ACT-010 | iam | ListRoles | 5 appels reussis en 300 secondes | [T1087.004](https://attack.mitre.org/techniques/T1087/004/) - Account Discovery / Cloud Account | Discovery |
| CS-CLOUD-ACT-011 | s3 | GetObject | 10 appels reussis en 300 secondes | [T1530](https://attack.mitre.org/techniques/T1530/) - Data from Cloud Storage | Collection |
| CS-CLOUD-ACT-012 | cloudtrail | StopLogging | Operation reussie | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) - Disable or Modify Cloud Log | Defense Impairment |
| CS-CLOUD-ACT-013 | cloudtrail | DeleteTrail | Operation reussie | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) - Disable or Modify Cloud Log | Defense Impairment |
| CS-CLOUD-ACT-014 | ec2 | RunInstances | 3 appels reussis en 300 secondes | [T1578.002](https://attack.mitre.org/techniques/T1578/002/) - Create Cloud Instance | Defense Impairment |
| CS-CLOUD-ACT-015 | ec2 | AuthorizeSecurityGroupIngress | Ouverture publique SSH/RDP ou tous protocoles | [T1686.001](https://attack.mitre.org/techniques/T1686/001/) - Cloud Firewall | Defense Impairment |
| CS-CLOUD-ACT-016 | signin | ConsoleLogin | Échec isolé | Non attribuée | — |
| CS-CLOUD-ACT-017 | signin | ConsoleLogin | 5 échecs en 300 secondes | [T1110](https://attack.mitre.org/techniques/T1110/) - Brute Force (hypothèse) | Credential Access |
| CS-K8S-001 | kubernetes | AccessForbidden | Refus RBAC | Non attribuée | — |
| CS-K8S-002 | kubernetes | AccessForbidden | 5 refus en 300 secondes | Non attribuée | — |

### Couverture du catalogue (pas un taux d'efficacité)

- Catalogue avancé : 19 règles, dont 15 associées à 9 identifiants MITRE distincts.
- Catalogue classique : 5 règles, dont 4 associées à T1110 ou T1112 ; l'échec PostgreSQL isolé n'est pas attribué.
- Total attendu : 24 règles, 19 associées et 10 identifiants distincts (techniques et sous-techniques).
- Le mapping est proposé sur la base des comportements observés. Il ne prouve ni la malveillance ni le succès d'une attaque.
- ListUsers et ListRoles : T1087.004, explicitement décrits dans la source MITRE.
- PutBucketPolicy seul ne démontre pas un transfert vers un autre compte (T1537).
- Un refus RBAC Kubernetes ne démontre ni une élévation effective de privilèges, ni une méthode d'authentification.
- Le catalogue est enrichi dans l'API. Les nouvelles évaluations conservent leur mapping dans les preuves ; les anciennes exposent le référentiel actuel en lecture seule.
- La vue MITRE Wazuh demeure distincte des évaluations Cloud. Aucune migration ni réécriture des données historiques.

## 3. Resultats de validation historiques

Voir [la nouvelle campagne](RAPPORT_VALIDATION_TECHNIQUE.md) pour les suites rejouees. Les comptes ci-dessous ne sont pas cumulables.

- 15 regles implementees.
- 10 signatures directes.
- 5 regles contextuelles.
- 27/27 tests unitaires des signatures directes.
- 33/33 tests API.
- 6/6 tests d'isolation sur ListUsers.
- 21/21 tests de non-regression apres extension.
- Persistance SQLite verifiee.
- Score de risque observe : 66.5/100.

## 4. Isolation et correlation

Les regles de frequence utilisent une fenetre glissante
de 300 secondes et un perimetre commun :
identite, compte, region, source et type d'action.
Les operations echouees et les evenements futurs
sont exclus du comptage.

## 5. Limites

- Les tests utilisent des evenements synthetiques.
- Le taux de reussite des tests ne mesure pas
  le taux de detection des attaques reelles.
- Les seuils sont experimentaux.
- Une operation sensible peut etre legitime.
- ACT-001 ne prouve pas un transfert de donnees.
- ACT-011 ne prouve pas une exfiltration.
- ACT-014 compte les appels et non les instances.
- ACT-015 ne prouve pas une compromission.
- Les associations MITRE representent des hypotheses
  de detection et non une couverture exhaustive.

## 6. References

- https://attack.mitre.org/
- https://attack.mitre.org/techniques/T1685/002/
- https://attack.mitre.org/techniques/T1686/001/
