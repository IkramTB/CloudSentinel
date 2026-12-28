# CloudSentinel — sécurité et isolation du 15 décembre 2026

## Contrôles réalisés

| Domaine | Preuve et portée |
|---|---|
| Session | Jeton opaque en mémoire, pas de persistance applicative dans les deux stockages Web. Réinitialisation du cache, contrôle périodique et à la reprise de focus. Rejeu refusé après déconnexion et modification de mot de passe. Le délai réel d’expiration n’a pas été attendu intégralement |
| Rôles | Contrôle des URL et refus serveur pour analyste et observateur. Création, doublon, modification, désactivation, réactivation et invalidation des sessions sur copie. L’administrateur actif unique ne peut se désactiver. La branche de comptage du dernier administrateur est également présente dans accounts.py |
| Rétention | Prévisualisation et exécution testées sur copie avec ligne ancienne synthétique, consultation des événements de rétention. L’exécution reste conditionnée au drapeau serveur. Le navigateur ne connaît pas les durées configurées |
| Fichiers | Liste bornée, extension et nom déterminés localement, identifiant hexadécimal strict, validation Zod et validation des cellules CSV citées ou non. Téléchargements des détections CSV et JSON, des listes Cloud CSV et du dossier JSON vérifiés. Le contenu des exports doit être traité comme confidentiel |
| Rendu | React affiche du texte, aucun rendu HTML volontaire des champs F5. Tests de rejet des identifiants invalides et des cellules de formule. Aucun test offensif externe. Ce contrôle ne garantit pas l’absence de toute faille XSS |
| Intégrité de réponse | Dossiers versionnés, conflits 409, accord distinct, contrôle des preuves, refus du rejeu et zéro action externe. Cinq playbooks simulés en navigateur. Preuves API antérieures réutilisées pour les refus individuels |
| Dépendances | npm ls et npm audit --offline, 213 dépendances recensées et aucune alerte retournée hors ligne. Le cache local peut être incomplet. Aucun avis en ligne actualisé, aucune installation ou mise à jour |
| Recherche ciblée | Aucune signature recherchée de clé privée, jeton courant ou secret littéral long dans le bundle et les fichiers texte examinés. Les identifiants de session ne sont pas montrés dans les figures. Contrôle par motifs, sans garantie exhaustive |
| TLS | Communications Wazuh inchangées, vérification des certificats conservée. HTTP exclusivement en boucle locale pour Vite et FastAPI. Aucun déploiement public |

## SQLite réelle

Le fichier /mnt/d/CloudSentinel/database/cloudsentinel.db est utilisé par le service principal sur 8001. Recette sur 15173 vers 18081 et bases privées validation.db. Démonstration sur 15174 vers 18181 et lab.db temporaire. Les tests Python s’exécutent dans une copie de l’arborescence avec interdiction de connexion SQLite hors répertoire privé. Les contrôles de données réelles utilisent mode=ro.

L’empreinte du relevé du 14 décembre F1E2A3FD97EF84EA33CF7489AE916AF5B5A26797B48693C28AA7BA5840E6C20E diffère de la reprise. L’audit montre des connexions réussies entre les deux observations et une évolution du dernier accès. L’origine de ces connexions et la totalité des écritures intermédiaires ne peuvent être attribuées avec certitude.

Le 15 décembre, reprise, essais, campagne intégrale, catalogue et contrôle après démonstration concordent sur FAEF6DE84C3F11A1337E009CF372AD1C3B6D7E1460949FC3C4520CDF158CE010. Les 22 tables métier sont identiques entre les observations du 14 et du 15, y compris ingestion_checkpoint. Contrôle d’intégrité ok et aucune anomalie de clé étrangère. Un compte réel, aucun compte de laboratoire, aucun incident, événement Cloud, accord ou résultat SOAR de recette. Les 55 détections incluent la donnée TEST-001 historique. Aucune restauration.

## Risques résiduels et recommandations

Conserver les archives et exports localement, notamment les contenus de preuve fournis par le serveur. Les journaux de sécurité ne sont pas immuables. Réexaminer la configuration de rétention et les autorisations avant toute exécution hors laboratoire. La portée des sondes Manager et Indexer est conjointe. Les contrôles de contraste, de clavier et de tailles d’écran ne valent pas certification WCAG. Avant toute exposition réseau, prévoir TLS de bout en bout, politique de gestion des secrets, audit de dépendances actualisé et étude de dimensionnement. LocalStack, collecte CloudTrail directe et audit réel Prowler restent à qualifier. Les imports ASFF sont testés sur jeux synthétiques. Aucun moteur contextuel expérimental n’est déclaré opérationnel.
