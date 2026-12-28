# Démonstration PFA — CloudSentinel

Ikram TBAIK et Ilyasse BOUATIA · Encadrement de Hatim Jaadouni

## Avant la soutenance

Utiliser le dépôt complet sur Windows et WSL2. Depuis D:\CloudSentinel, contrôler le laboratoire sans publier de serveur. Le test crée un répertoire éphémère, initialise le schéma depuis les définitions v7 en lecture seule et vérifie les trois rôles via FastAPI TestClient.

```powershell
pwsh.exe -File dashboard/demo/start.ps1 -Mode check
```

Résultat attendu sur le jeu contrôlé le 15 décembre — trois comptes, une détection FIM synthétique, huit actifs Moto, dix observations, deux incidents, deux demandes dont une consommée, une simulation. Le contrôle ne démarre pas de serveur persistant.

1. Dans un terminal interactif PowerShell dédié, exécuter la commande suivante. Saisir trois secrets temporaires distincts de 12 à 128 caractères, sans compte personnel et hors projection. Ne pas rediriger l’entrée du terminal.
```powershell
pwsh.exe -File dashboard/demo/start.ps1 -Mode api
```
2. Dans un deuxième terminal à la même racine, une fois 18181 disponible, lancer le frontend dédié.
```powershell
pwsh.exe -File dashboard/demo/start.ps1 -Mode ui
```
3. Ouvrir http://127.0.0.1:15174 et vérifier le bandeau de démonstration. En cas de doute sur le port ou le bandeau, arrêter avant toute saisie. Les sessions sont en mémoire, utiliser des fenêtres différentes pour les rôles.

## Parcours conseillé

| Étape | Acteur | Preuve à montrer |
|---|---|---|
| 1 | demo-observer | Indicateurs SOC, droits réduits, profil et absence des modules d’administration |
| 2 | demo-analyst | Detections, règle CS-FIM-001, preuve synthétique, risque puis techniques MITRE disponibles |
| 3 | demo-analyst | Cloud Security, inventaire par service, actif, historique et filtre FAIL. Expliquer 5 / 8 et les deux indéterminés |
| 4 | demo-analyst | Créer un dossier depuis la détection, ajouter une note puis passer à TRIAGED. Demander windows-registry en motivant la revue |
| 5 | demo-admin | Ouvrir Approvals, choisir le même dossier, contrôler les preuves et approuver depuis le compte distinct |
| 6 | demo-analyst | Ouvrir Simulations, choisir le dossier, simuler une seule fois. Lire les recommandations, le journal et exporter le JSON |
| 7 | demo-admin | Créer un compte temporaire, changer son rôle puis le désactiver. Ouvrir l’audit et prévisualiser la rétention. Montrer Reports, CSV et JSON |
| 8 | Binôme | Conclure avec les résultats des suites et les limites du laboratoire |

L’analyste créateur voit son dossier. Une attribution nécessaire doit précéder la demande, car la modification de version invalide l’accord. Une demande préchargée expire après une heure. Si nécessaire, recréer le laboratoire ou soumettre une nouvelle demande après une modification légitime. La chronologie des réponses appartient au dossier, le journal administratif a son propre périmètre.

Les captures Cloud complètent la démonstration. Le serveur de présentation bloque la collecte directe, les alertes Wazuh brutes et l’ingestion. Seules les ressources Moto enregistrées alimentent le jeu initial. Les contrôles de disponibilité Wazuh peuvent échouer si les services locaux sont indisponibles. Ne pas présenter cet échec comme une collecte. Aucune remédiation réelle.

## Arrêt et remise à zéro

Se déconnecter des trois comptes. Fermer le frontend puis l’API avec Ctrl+C dans leurs terminaux propriétaires. Un arrêt normal du contexte temporaire libère uniquement sa base de démonstration. Relancer api puis ui pour obtenir une session neuve et choisir de nouveaux secrets. Les téléchargements restent sur le poste, les conserver dans un emplacement protégé. En cas d’interruption brutale, identifier le processus et son chemin avant toute intervention. Aucun nettoyage automatique du projet ou de la base principale.
