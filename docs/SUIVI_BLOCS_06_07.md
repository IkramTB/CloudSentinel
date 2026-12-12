# Suivi des blocs 6 et 7

Le bloc 6 ajoute des lectures agrégées et des exports bornés au schéma v5. Les indicateurs Wazuh agrégés sont accessibles aux observateurs. Les détails, exports et données Cloud exigent un rôle opérateur. La télémétrie, les tendances et les nombres d'objets sont distingués.

Le bloc 7 prépare une migration additive sur copie, l'accès par incident, un journal transactionnel, la concurrence optimiste et l'approbation à deux personnes. Les playbooks ne contiennent que des consignes déclaratives et les simulations se limitent à des résultats locaux. Les deux blocs auront des périmètres Git distincts.

## Résultats

| Étape WSL2 | Réussis | Échecs | Ignorés | Durée |
|---|---:|---:|---:|---:|
| Référence | 102 | 0 | 0 | 29,47 s |
| Bloc 6 avant bloc 7 | 104 | 0 | 0 | 32,97 s |
| Blocs 6 et 7 | 110 | 0 | 0 | 37,77 s |

Le premier test d'export omettait l'événement source exigé par le modèle historique. La fixture a été corrigée. La sonde SQLite a ensuite été interceptée et aucun accès interdit n'a été relevé pendant les suites réussies. SHA-256 réel avant et après, `05a4875592ce49846e607bcf6664207bd9707994e2aa5b8327b49efe1a4ae5cd`.

La copie v5 a été migrée deux fois en v6. Intégrité correcte, clés étrangères valides et dix-huit tables applicatives conservées ligne par ligne. Les deux instantanés intermédiaires et les listes de fichiers sont dans reports/block6 et reports/block7. Les mesures sont locales, hors HTTP et sans extrapolation de charge.

SQLite v6 a été activée le 12 décembre 2026 après restauration et répétition sur une copie de la sauvegarde v5. Les 18 tables historiques sont conservées. La preuve administrateur confirme les lectures SOC et incident, les exports autorisés, les cinq playbooks et la révocation sans session résiduelle. La collecte réelle LocalStack et l'audit Prowler sur ressources restent à qualifier.

Clôture technique : 104 tests sur l'état intermédiaire reconstruit en 34,81 s et 110 tests après activation en 41,00 s. Le garde-fou est passé avec une empreinte v6 stable avant et après. Le scénario SOC/SOAR sur la copie restaurée a confirmé le workflow et zéro action externe. Readiness 200 et TLS strict Manager et Indexer sur le laboratoire.

## Travaux à examiner pour le bloc 8

| Domaine | Fonctionnalités, risques et optimisations |
|---|---|
| Frontend | Intégrer les écrans aux contrats et tester RBAC, session révoquée, affichage des notes comme texte et états vides ou inconnus |
| SOC | Ventiler MITRE dans le temps et compléter les regroupements CSPM par service, sévérité et provenance |
| Incidents | Ajouter les séries temporelles et la ventilation par analyste avec contrôle de visibilité ; définir MTTA et MTTR à partir d'horodatages fiables |
| Performance | Mesurer HTTP concurrent, volumes de réponse et coût des agrégats ; évaluer index composites et pagination par curseur selon les plans observés |
| Traçabilité | Évaluer l'intégrité du journal, la cohérence de l'export de dossier et la conservation des preuves |
| Qualification | Valider séparément la collecte LocalStack et l'audit Prowler dans le laboratoire autorisé |
| Réponse | Conserver le mode simulation et tester la séparation des responsabilités avec des opérateurs distincts |
