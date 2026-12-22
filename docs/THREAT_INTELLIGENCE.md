# CloudSentinel · Threat Intelligence

## Architecture

```mermaid
flowchart LR
 W[Page Wazuh validée] --> I[Ingestion existante]
 I -->|Après validation SQLite| X[Extraction structurée]
 H[Archive de laboratoire] --> X
 X --> E[(Preuves TI)]
 D[(Liens detection_events)] --> R[Résolution locale]
 E --> R
 L[Liste locale datée] --> R
 S[Spamhaus DROP IPv4] --> C[(Cache TI)]
 A[AbuseIPDB facultatif] --> C
 C --> R
 R --> F[FastAPI avec RBAC et audit]
 F --> U[React · Threat Intelligence]
 U --> V[Détail de détection]
```

Le traitement d’une page validée est automatique et sans requête externe. Une erreur TI est journalisée après la transaction principale et ne bloque pas le checkpoint. Dans ce cas, la page doit être rejouée pour reconstituer ses liens. Les observations sont dédupliquées par document Indexer, type et valeur. Les liens vers les détections sont résolus à la lecture via detection_events.source_event_id. Les archives JSON ne fournissent pas cet identifiant Indexer. Leur espace de noms séparé empêche de déduire des associations par simple proximité temporelle.

Les champs structurés data, syscheck, file, source, destination et dns sont parcourus avec une profondeur bornée et un maximum de 64 indicateurs par événement. IP canoniques, IPv4 encapsulée dans IPv6, noms DNS en IDNA minuscules et empreintes hexadécimales de 32, 40, 64 ou 128 caractères. Les textes libres, comptes et URL ne servent pas de sources de réputation. Les numéros ATT&CK proviennent des métadonnées MITRE des alertes et détections liées. Une association décrit le contexte, sans prouver la nature malveillante de l’indicateur.

## Sources et sécurité

- Le fichier facultatif database/cloudsentinel.ioc.json est une liste locale sous contrôle de l’opérateur. Format JSON tableau de lignes avec kind (ip, domain ou hash), value, status (suspicious ou malicious) et expires (secondes Unix UTC). Taille maximale de 1 Mo. Une entrée absente ne vaut pas validation. Exemple syntaxique sans indicateur réel, expiré par construction : `[{"kind":"domain","value":"example.invalid","status":"suspicious","expires":1}]`.
- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) fournit une liste publique de préfixes IPv4. Chargement manuel du flux JSON officiel, sans paramètre utilisateur et sans envoi d’IOC. Vérifier les conditions de réutilisation du fournisseur avant redistribution. Cache de 24 h. Maximum de quatre tentatives sur 24 h espacées d’au moins une heure.
- [AbuseIPDB Check](https://docs.abuseipdb.com/) est facultatif. Définir côté processus backend ABUSEIPDB_API_KEY et TI_RELEASED_IPV4, liste séparée par des virgules d’IPv4 publiques dont la divulgation est explicitement approuvée. Ne jamais autoriser une adresse sensible, même publique. Une requête administrateur traite la première IP admissible hors cache, par ordre lexical. Paramètres limités à cette IP et à 90 jours. Clé en en-tête, TLS vérifié, aucune redirection ni proxy d’environnement. Aucun transfert de domaine, empreinte, alerte, adresse privée ou IPv6. Cache de 6 h, au moins 10 secondes entre tentatives, 50 maximum sur 24 h.
- SQLite auxiliaire cloudsentinel.ti.sqlite3 dans le répertoire de la base configurée. Protéger les fichiers comme les journaux SOC. Le quota est réservé en transaction avant HTTP. Une réponse expirée ne produit plus de verdict. La date d’une source distante indique la dernière tentative et la date locale indique la lecture du fichier. GET /api/intelligence est réservé à admin et analyst. POST /api/intelligence/DROP et POST /api/intelligence/AbuseIPDB requièrent admin. Consultations, appels et refus sont audités. Aucun secret dans React.

```mermaid
sequenceDiagram
 participant O as Administrateur
 participant F as FastAPI
 participant C as SQLite TI
 participant A as AbuseIPDB
 O->>F: Évaluer une IP
 F->>F: Session, rôle, audit et liste autorisée
 F->>C: Contrôler expiration et réserver le quota
 alt IP publique approuvée, cache expiré et quota disponible
 F->>A: CHECK IP uniquement, horizon 90 jours
 A-->>F: Score ou erreur
 F->>C: Valider IP et score ou consigner indisponibilité
 else Source non admissible ou cache valide
 F-->>O: État sans appel distant
 end
```

### Interprétation

La politique interne classe une correspondance DROP ou un score AbuseIPDB ≥ 90 comme malveillant et un score de 25 à 89 comme suspect. Une correspondance locale explicite est conservée si elle est plus sévère. Un score inférieur ou une recherche DROP sans correspondance donne inconnu en l’absence d’autre signal. Non évalué indique l’absence de verdict exploitable. Le score du fournisseur ne représente pas une probabilité d’attaque. Aucun blocage ni incident n’est déclenché par TI.

## Validation et soutenance

[Mesures du rejeu](../reports/ti/metrics.json) · [Bureau](../reports/ti/TI.png) · [Mobile](../reports/ti/TI-mobile.png)

Le rejeu isolé des 8 618 alertes Wazuh a donné 9 796 associations événement-indicateur, dont 4 873 indicateurs distincts (4 872 empreintes et une IP). Aucun domaine structuré compatible. Les 4 873 ont un contexte MITRE et restent non évalués hors ligne. Les zéros affichés pour suspects et malveillants ne mesurent donc pas la sécurité du parc. Aucune réputation réelle n’a été attribuée pendant la campagne. Le rattachement aux détections, les domaines et les réponses HTTP, dont erreurs et quotas, sont vérifiés sur données contrôlées. Les captures ne contiennent aucun résultat de réputation simulé. Le bandeau des services externes est indépendant du rejeu.

Depuis backend sous WSL, exécuter les contrôles ciblés dans un répertoire temporaire sur D.

```bash
export TMPDIR=/mnt/d/CloudSentinel/reports/ti
.venv/bin/python -B validate_ti.py
.venv/bin/python -B -m pytest -q tests/test_intelligence.py tests/test_ingestion_service.py
cd ../dashboard
PYTHONPATH=../backend CLOUDSENTINEL_PROFILE=development CLOUDSENTINEL_DOCS=false ../backend/.venv/bin/python -B demo/lab.py --ti
```

Le lanceur lit l’archive locale de validation du 20 décembre 2026 et demande les trois secrets temporaires du laboratoire. L’option --ml peut être ajoutée pour présenter les deux modules. Le laboratoire interdit les POST TI. Depuis dashboard dans un autre terminal PowerShell avec le Node du projet sur PATH :

```powershell
npm.cmd test -- tests/intelligence.test.tsx
npm.cmd run build
$env:CS_API_PORT='18181'
npm.cmd run dev -- --port 15174
```

Ouvrir http://127.0.0.1:15174/intelligence avec le compte temporaire administrateur ou analyste après connexion. Filtrer sur IP puis empreintes, consulter la règle et les techniques. Les IP et domaines sont masqués visuellement dans la démo. Les 20 dernières alertes par indicateur sont affichées avec des références abrégées. Arrêter les deux terminaux avec Ctrl+C.

### Limites

Les sources externes ont été testées par doublures, sans homologation en ligne. Les domaines et empreintes utilisent la seule liste locale. Les anciennes détections sans preuve TI ne sont pas reconstituées automatiquement. La liste complète est chargée côté navigateur puis filtrée et paginée. Pour une exploitation continue, prévoir pagination serveur, politique de rétention des preuves et supervision des échecs de collecte.
