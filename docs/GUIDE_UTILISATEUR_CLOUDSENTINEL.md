# Guide utilisateur CloudSentinel

## Tous les comptes

Se connecter avec l’identifiant attribué et un mot de passe personnel hors démonstration. Les rôles disponibles sont administrateur, analyste SOC et observateur. L’icône de profil en haut donne accès à My Profile et Account Security. Entrer l’ancien mot de passe et deux fois le nouveau. Après réussite, toutes les sessions sont révoquées. Un refus 401 impose une reconnexion. Il n’existe ni inscription publique ni réinitialisation autonome.

SOC Overview synthétise les signaux. Threat Analytics permet de lire les séries et les distributions. Detections présente les lignes autorisées et MITRE les techniques observées. L’observateur reste sur les indicateurs et listes autorisés. Les tactiques ne sont pas déduites des techniques.

## Analyste SOC et administrateur

- Consulter le détail d’une détection, son risque et ses sources. Créer un dossier avec une preuve pertinente.
- Dans Cloud Security, filtrer les actifs, lire les versions de configuration et consulter les observations. Le taux exclut UNKNOWN. Les vues limitées explicitent leur périmètre. Les collectes sont réservées au simulateur local. Vérifier l’environnement avant toute écriture.
- Les imports CloudTrail et Prowler ASFF acceptent des lots de 1 à 25 éléments et au plus 16 384 octets. Confirmer la provenance exacte. Consulter le résultat et les doublons. Un import ne lance pas un audit Prowler.
- Behavioral Analytics présente la référence MAD et les évaluations. L’approbation d’une référence et les associations d’identité sont réservées à l’administration.
- L’analyste voit les dossiers créés ou attribués. Qualifier, documenter et associer les preuves avant la proposition. Un conflit 409 nécessite une relecture. Seul un autre administrateur peut approuver la demande. Une simulation valide présente les recommandations sans action externe. Un accord consommé ne peut pas être rejoué.
- Reports centralise les exports de détections et les listes Cloud en CSV ou JSON. Choisir les filtres, la limite et le décalage. Les listes sont limitées à 100 résultats par requête. Pour un dossier visible, renseigner son identifiant de 32 caractères hexadécimaux ou utiliser Exporter JSON depuis la fiche. Conserver les téléchargements hors diffusion publique.
- System Health distingue les sondes actuelles du dernier état des collectes. Une sonde conjointe négative ne permet pas de déduire quel service Wazuh est responsable.

## Administration

Ouvrir Users & Roles puis Overview. Le compteur s’arrête aux 100 premiers comptes si nécessaire. Les filtres de la liste et de l’audit concernent la page. Sélectionner un identifiant pour consulter sa fiche. Créer un compte avec le droit minimal, confirmer le mot de passe puis valider. Toute modification effective de rôle ou d’activation révoque les sessions concernées. L’automodification et le retrait du dernier administrateur actif sont protégés. La matrice RBAC est informative.

Audit Logs permet de filtrer les résultats HTTP et sélectionner une trace. Data Retention présente une estimation bornée de 1 à 1 000 éléments par catégorie. La prévisualisation écrit une trace d’audit. Une exécution demande une confirmation supplémentaire et une autorisation serveur. Les volumes peuvent évoluer entre les deux opérations. La suppression est irréversible. Pour une présentation, rester sur la prévisualisation.

## Incidents d’utilisation

401 — se reconnecter. 403 — vérifier le rôle et le dossier. 409 — relire l’état ou corriger l’identifiant dupliqué. 422 — vérifier format et préconditions. 429 — respecter le délai avant une nouvelle tentative. 503 — vérifier les services. Après une réponse réseau incertaine, consulter le journal avant de recommencer. Quitter par Déconnexion.
