# Design system — CloudSentinel

Le 14 décembre 2026, le thème noir, turquoise et émeraude de SOC Overview est validé comme identité officielle de CloudSentinel. Les styles de base de dashboard/src/style.css et console.css sont complétés par overview.css pour le cadre commun et workspace.css pour les vues spécialisées. Le symbole vectoriel original public/sentinel.svg associe un bouclier et trois strates. La page de connexion emploie un radar CSS sans données opérationnelles.

## Fondations

| Fonction | Couleur |
|---|---|
| Fond de la console | #020304 |
| Panneau | #101213 |
| Action principale | #2DD4BF |
| Accent | #5EEAD4 |
| Succès | #22C78D |
| Avertissement | #D6A24A |
| Critique | #D95353 |
| Texte | #F2F4F5 |

Segoe UI et sans-serif, chiffres tabulaires pour les mesures. Dès 1200 px, rail réduit à 5,7 vw et en-tête de 65 à 98 px. La vue SOC répartit le risque, le flux logique et les indicateurs opérationnels sur trois colonnes de proportions 22,7/54,2/23,1. Espacement de 4 à 7 px sur bureau. Les sources occupent toute la largeur. Associer un libellé à la couleur de statut.

PageShell et TopBar encadrent les routes dans App.tsx. SectionHeader, FilterBar, ChartCard, TableCard et ActivityCard composent les pages. Les noms KpiCard, PanelCard, StatusBadge, SeverityBadge et EmptyState partagent leurs implémentations avec Kpi, Panel, Badge et Empty dans components/ui.tsx. Result gère LoadingState et les erreurs. La jauge distingue le risque moyen du SOC et le score individuel du détail.

Sur Detections, les indicateurs décrivent uniquement les lignes affichées, sans la ligne supplémentaire de pagination. Sous 761 px chaque ligne devient une fiche. Sur MITRE, chaque case représente le nombre d’associations d’une technique sur un intervalle UTC. L’intensité est normalisée par le maximum visible. Les tactiques absentes du contrat ne sont pas déduites. Voir le comparateur local `reports/frontend/harmonisation/COMPARAISON.html`.

## Navigation

Barre latérale sur bureau, volet refermable sur tablette et mobile. En-tête avec titre, actualisation, date du dernier succès et menu de session. Logo local original. Les entrées accessibles ouvrent une route active. Masquer toute rubrique sans droit identifié.

| Groupe | Vues et extensions |
|---|---|
| Supervision | SOC Overview, Threat Analytics, Detections, MITRE ATT&CK |
| Cloud Security | Cloud Assets, Cloud Posture, Data Sources |
| Incident Response | Incidents, Investigation, Playbooks, Approvals |
| Administration | Users & Roles, Audit Logs, Data Retention, matrice RBAC |
| Reporting | Reports & Exports, System Health |
| Account | My Profile, Account Security |

## Composants et interactions

Carte KPI avec unité, période et source. Graphiques avec axes, légende, infobulle et équivalent texte. Tableau sémantique avec en-têtes, état du tri, filtres réinitialisables et pagination. Badges accompagnés de texte. Limiter le défilement horizontal au tableau. Passer de plusieurs colonnes à une colonne sur mobile.

Différencier le chargement (squelette et aria-busy), le zéro connu, la collection vide, la valeur inconnue, l’accès refusé et l’erreur de transport. En cas d’échec partiel, conserver les autres panneaux et proposer une reprise ciblée. En cas d’échec, le composant Result remplace la valeur par une alerte role=alert. La cloche ouvre les états des sondes. Dialogues avec titre, focus initial, Échap et restitution du focus. Navigation clavier visible et réduction des animations selon les préférences système.

Essais à 390, 820, 1366, 1440, 1536 et 1920 px. Le flux et les détections passent en premier sur écran étroit. Aucun audit WCAG exhaustif. Les captures de référence locales sont répertoriées dans le [suivi](SUIVI_FRONTEND_F1_F2.md).

## Connexion et continuité visuelle

Les règles de pages/login.css restent limitées à la connexion. Deux zones sur bureau et tablette, puis priorité au formulaire avec radar réduit jusqu’à 760 px. Le bouclier et la grille sont décoratifs. Le faisceau effectue une rotation en douze secondes. La préférence de réduction du mouvement neutralise la rotation et la transition de connexion. Le fond des champs remplis automatiquement est #080E10. Conserver les attributs username et current-password et le contour turquoise au focus.

Conserver le vocabulaire de couleur des badges avec un texte lisible. Un risque élevé progresse vers le rouge. Les couleurs du flux logique ne sont pas des mesures de disponibilité. Toute nouvelle page doit réutiliser le cadre, les panneaux et les états communs. Vérifier le clavier, les petits écrans et les rôles avant validation, sans modifier les vues approuvées pour les besoins d’une extension.

## Déclinaison F3 et F4

Les vues opérateur partagent PageShell, les variantes de Panel et la bande KPI de SOC Overview. Les styles complémentaires sont limités aux opérations, à leurs onglets et aux accès du rail. Une seconde navigation conserve les raccourcis de supervision. Les cartes logiques IAM, S3 et EC2 indiquent des volumes observés sans découverte de liens réseau. La jauge CSPM distingue la répartition des observations et le taux hors UNKNOWN. La chronologie des incidents identifie l’acteur par son numéro. Les dossiers simulés de recette sont signalés dans la navigation secondaire.

La confirmation native annonce l’effet avant une mutation sensible. Les états refusés ou incompatibles doivent conserver une explication visible. Les tableaux utilisent un défilement interne sur écran étroit. La typographie monospace est réservée aux détails structurés et aux différences de configuration. Aucun état de disponibilité ne doit découler de la seule présence d’une source au catalogue.
### Formulaires et périmètre des indicateurs F3/F4

Donner un nom accessible à chaque contrôle, conserver le contour de focus de 2 px, annoncer le chargement avec role=status et les erreurs avec role=alert. Les confirmations indiquent l’opération demandée. Associer au chiffre sa population de référence, signaler les pages et historiques partiels et distinguer une donnée indisponible d’un zéro constaté. Conserver le défilement horizontal dans le tableau sans élargir le document.

### Extension F5 et F6

La console Office utilise les surfaces et tokens existants. La barre secondaire suit la rubrique active. Les contrôles de rôles utilisent des jauges natives accompagnées de l’effectif exact. Les états d’accès, de rétention et d’export sont accompagnés de texte. Les champs sensibles sont masqués par défaut. Les détails d’audit ne présentent pas l’identifiant interne de requête. Les formats étroits conservent le défilement local des tableaux. La préférence de réduction des animations est prise en compte dans les panneaux Office. L’environnement de démonstration est signalé à la connexion et dans la barre supérieure. Les tailles de contrôle sont 1920 × 1080, 1536 × 864, 1366 × 768, 820 × 1180 et 390 × 844.
