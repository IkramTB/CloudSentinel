# CloudSentinel - Matrice MITRE ATT&CK Cloud

Date de validation : 26 decembre 2026

## 1. Objectif

Detection des activites Cloud sensibles ou suspectes
a partir des observations AWS CloudTrail.

## 2. Catalogue des regles

| Identifiant | Service | Action | Condition | Technique | Tactique |
|---|---|---|---|---|---|---|
| CS-CLOUD-ACT-001 | s3 | PutBucketPolicy | Operation reussie | [T1537](https://attack.mitre.org/techniques/T1537/) - Transfer Data to Cloud Account | Exfiltration |
| CS-CLOUD-ACT-002 | iam | AttachRolePolicy | Operation reussie | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) - Additional Cloud Roles | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-003 | iam | PutRolePolicy | Operation reussie | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) - Additional Cloud Roles | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-004 | iam | CreateUser | Operation reussie | [T1136.003](https://attack.mitre.org/techniques/T1136/003/) - Cloud Account | Persistence |
| CS-CLOUD-ACT-005 | iam | CreateAccessKey | Operation reussie | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) - Additional Cloud Credentials | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-006 | iam | AttachUserPolicy | Operation reussie | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) - Additional Cloud Roles | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-007 | iam | PutUserPolicy | Operation reussie | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) - Additional Cloud Roles | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-008 | iam | AddUserToGroup | Operation reussie | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) - Additional Cloud Roles | Persistence / Privilege Escalation |
| CS-CLOUD-ACT-009 | iam | ListUsers | 5 appels reussis en 300 secondes | [T1087.004](https://attack.mitre.org/techniques/T1087/004/) - Account Discovery - Cloud Account | Discovery |
| CS-CLOUD-ACT-010 | iam | ListRoles | 5 appels reussis en 300 secondes | [T1069.003](https://attack.mitre.org/techniques/T1069/003/) - Cloud Groups | Discovery |
| CS-CLOUD-ACT-011 | s3 | GetObject | 10 appels reussis en 300 secondes | [T1530](https://attack.mitre.org/techniques/T1530/) - Data from Cloud Storage | Collection |
| CS-CLOUD-ACT-012 | cloudtrail | StopLogging | Operation reussie | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) - Disable or Modify Cloud Log | Defense Impairment |
| CS-CLOUD-ACT-013 | cloudtrail | DeleteTrail | Operation reussie | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) - Disable or Modify Cloud Log | Defense Impairment |
| CS-CLOUD-ACT-014 | ec2 | RunInstances | 3 appels reussis en 300 secondes | [T1578.002](https://attack.mitre.org/techniques/T1578/002/) - Create Cloud Instance | Defense Impairment |
| CS-CLOUD-ACT-015 | ec2 | AuthorizeSecurityGroupIngress | Ouverture publique SSH/RDP ou tous protocoles | [T1686.001](https://attack.mitre.org/techniques/T1686/001/) - Cloud Firewall | Defense Impairment |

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
