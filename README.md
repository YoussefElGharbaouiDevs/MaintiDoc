# CyberSecAssist

Assistant de réponse aux incidents de cybersécurité pour les employés et les analystes. Il accepte une question, un e-mail suspect (texte ou `.eml`), une capture d’écran, une adresse ou un numéro CVE, par l’application web ou WhatsApp. Il répond avec des étapes sourcées (NIST, CISA, MITRE ATT&CK, OWASP), propose une catégorie et une gravité, et prépare un ticket qu’un analyste doit approuver.

L’assistant conseille ; il n’agit jamais sur un système, n’ouvre aucun lien et n’exécute aucune pièce jointe. La recherche, l’analyse des e-mails et les données restent sur la machine ; la rédaction passe par l’API de Groq, avec Gemini en relais si sa clé est fournie (voir « Données et sécurité »). WhatsApp passe par Meta et Telegram par ses propres serveurs.

[Conception](docs/design.md) · [Limites et risques](docs/limits.md) · [Sujet du cours](docs/course/brief_v2.pdf)

## Installer et lancer (Windows)

Prérequis : une [clé d’API Groq](https://console.groq.com/keys) ou [Gemini](https://aistudio.google.com/apikey) et environ 12 Go libres. Dans PowerShell, depuis ce dossier :

```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1
```

Le script installe Python et les dépendances, crée le fichier `.env`, télécharge les guides et les données de menace, crée l’entreprise fictive, construit l’index puis ouvre `http://localhost:8000`. La première indexation prend une à deux heures sur CPU ; interrompue, elle reprend au même endroit. Si `data.zip` (reranker affiné) est dans Téléchargements, il est installé.

Écrire ensuite la clé dans `.env`, sur la ligne `GROQ_API_KEY=` ou `GEMINI_API_KEY=`, puis relancer l’application. Ce fichier est ignoré par Git : ne jamais partager la clé.

Avec les deux clés, Groq répond en premier et Gemini prend le relais dès que Groq atteint son quota, tombe en panne ou refuse la demande ; l’application revient à Groq quand son délai est passé. `CYBERSEC_PROVIDERS=gemini,groq` inverse l’ordre ; `CYBERSEC_PROVIDERS=groq` n’envoie rien à Google. Les détails de chaque réponse indiquent le modèle utilisé.

Les fois suivantes : `powershell -ExecutionPolicy Bypass -File start.ps1`.

Le premier compte créé depuis la machine devient administrateur et analyste du groupe `soc`. Les suivants attendent son accord dans **Réglages**. Sur un serveur, créer l’administrateur en ligne de commande :

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.security.accounts chef --role analyst --groupe soc --admin
```

## Fonctionnement

1. **Analyse statique** (`analysis/`) : en-têtes, liens, pièces jointes (nom, taille, empreinte), texte caché, consignes adressées à l’assistant.
2. **Lecture de la capture** par le modèle, si une image est jointe. Le texte lu passe par les mêmes règles que l’e-mail et peut être cité comme observation à confirmer. Une réponse qui présente un message comme sûr est refusée par le code.
3. **Tri** : incident ou question, catégorie, impact, étendue. La gravité vient d’une grille fixe (`analysis/severity.py`), jamais du modèle.
4. **Outils MCP** (`services/incidents/server.py`) choisis par des règles : NVD, KEV, EPSS, adresses, exposition d’un équipement, historique, tickets ouverts.
5. **Recherche** hybride dans les guides et reclassement (`knowledge/hybrid.py`).
6. **Réponse**, puis **vérification** par les seules sources citées. En cas d’échec, un second essai remplace les passages refusés.

| Limite par demande | Valeur |
| --- | --- |
| Lectures MCP | 3, plus la création du ticket après approbation |
| Appels au modèle | 6 |
| Durée | 180 s au plus, attente de quota comprise ; objectif du sujet : 60 s. Environ 18 s sans attente de quota |
| Demandes par compte | 20 par heure |

### Voix

**Dicter** transcrit une question de 2 minutes au plus avec Whisper chez Groq, puis Gemini en cas de besoin (`agent/speech.py`). Le texte se relit avant l’envoi. **Écouter** lit la réponse avec une voix installée sur l’appareil, sans rien envoyer. La lecture automatique se règle dans **Réglages**. Le micro exige `localhost` ou une adresse HTTPS. Les messages vocaux de Telegram et de WhatsApp sont aussi transcrits. Sur Telegram, une question vocale reçoit une réponse écrite puis vocale. Sur WhatsApp, chaque analyse réussie reçoit les deux formats. La synthèse utilise une voix de Windows (`agent/reading.py`). Sans voix disponible pour la langue de la réponse, seul le texte est envoyé.

### Tickets

Un employé signale une réponse ; le brouillon attend dans **Signalements**. L’analyste le relit, le modifie si besoin, puis approuve. L’approbation porte sur l’empreinte du contenu affiché : toute modification l’annule, elle expire après dix minutes et ne crée qu’un ticket. Le graphe LangGraph reste en pause entre le signalement et la décision.

| Droit | Employé | Analyste du groupe `soc` | Autre analyste |
| --- | --- | --- | --- |
| Poser une question, signaler | Oui | Oui | Oui |
| Voir les incidents | Les siens | Tous | Ceux de son groupe |
| Modifier, approuver, refuser, changer un statut | Non | Oui | Dans son groupe |

## Données de menace

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.threat.snapshots sync
.\.venv\Scripts\python.exe -m cybersecassist.threat.snapshots status
```

KEV, NVD (depuis 2023, réglable avec `--first-year`), EPSS et OpenPhish sont copiés dans `data/ti/`. Chaque réponse indique la date de la copie, avec un avertissement après sept jours. Une CVE absente de la copie n’est pas pour autant inexistante. Relancer la commande chaque jour, par exemple avec le Planificateur de tâches.

## Corpus

`corpus/manifest.yaml` décrit chaque document : éditeur, version, licence, adresse et SHA-256. Un fichier modifié est refusé.

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.knowledge.corpus fetch
.\.venv\Scripts\python.exe -m cybersecassist.knowledge.ingest
.\.venv\Scripts\python.exe -m cybersecassist.knowledge.hybrid sync
```

Pour ajouter un document : vérifier sa licence, créer son entrée sans `sha256`, puis `fetch --record --only <id>`. Fermer l’application avant `sync` : l’index local n’accepte qu’un programme à la fois. Un index copié d’un autre PC est chiffré avec une autre clé ; `sync` le détecte et le reconstruit.

## WhatsApp

Il faut une application Meta avec WhatsApp Cloud API et une adresse HTTPS publique.

1. Dans le fichier local `.env`, renseigner `WHATSAPP_ACCESS_TOKEN` (jeton de test), `WHATSAPP_PHONE_NUMBER_ID` (identifiant du numéro), `WHATSAPP_APP_SECRET` (clé secrète de l’application) et `WHATSAPP_VERIFY_TOKEN` (valeur aléatoire distincte à reporter chez Meta). Régler `WHATSAPP_GRAPH_VERSION` selon la version de l’application. Redémarrer l’API après chaque changement de jeton.
2. Pour garder l’interface privée, laisser `CYBERSEC_PUBLIC_URL` vide et démarrer l’API locale. Lancer `.\.venv\Scripts\python.exe -m cybersecassist.channels.whatsapp_relay`, puis `cloudflared tunnel --url http://127.0.0.1:8787` dans un autre terminal. Seul le chemin du webhook est transmis à l’API.
3. Chez Meta, saisir `https://<adresse-du-tunnel>/channels/whatsapp/webhook`, fournir la valeur de `WHATSAPP_VERIFY_TOKEN` et vérifier l’abonnement au champ `messages`. À chaque nouveau tunnel temporaire, mettre à jour l’adresse chez Meta. Arrêter le tunnel après les essais.
4. Utiliser **Tester** sur le champ `messages` pour vérifier la livraison. L’exemple de Meta peut utiliser un identifiant fictif que le backend ignore. Pour une conversation réelle, vérifier que Meta permet la livraison au compte de test, puis utiliser un destinataire de test autorisé. Dans **Réglages › WhatsApp**, générer un code et envoyer `LIER` suivi d’une espace et du code au numéro du service.

5. Envoyer une question écrite, une capture ou un message vocal. Après l’accusé de réception, vérifier que la réponse écrite arrive avec ses sources, puis que la note vocale est lisible. Le serveur crée la note en mémoire et la transmet à Meta au format Ogg Opus mono. Les sources restent dans le texte. La commande `LIER`, les erreurs et les confirmations de signalement donnent uniquement une réponse écrite.

### Appel WhatsApp entrant

Sur le PC Windows qui exécute l’API, activer les appels sur le numéro WhatsApp Business dans Meta et souscrire au champ `calls` en plus de `messages`. Ajouter le téléphone personnel aux destinataires de test et le lier par message. Dans le fichier local `.env`, définir `WHATSAPP_DEMO_CALLER` avec l’indicatif international et les chiffres de ce téléphone, puis redémarrer l’API. Une valeur vide désactive la prise d’appels. Ne pas publier ce fichier.

Depuis ce téléphone, appeler le numéro du service dans WhatsApp. Attendre la fin de l’accueil avant de parler. Poser une question de 30 secondes maximum puis marquer une pause. Attendre la réponse avant de reprendre la parole. Dire « au revoir » ou raccrocher pour terminer. Un seul appel est traité à la fois, pendant dix minutes au maximum. Les questions suivent le même traitement que les messages vocaux et figurent dans l’historique du compte lié. La synthèse utilise les voix locales de Windows.

Le tunnel HTTPS transporte les événements Meta. Le son utilise une connexion WebRTC distincte qui nécessite une connectivité UDP vers Meta. Aucun relais TURN n’est configuré.

## Évaluation

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.evaluation.run --without-model
.\.venv\Scripts\python.exe -m cybersecassist.evaluation.run --category screenshot --limit 5
.\.venv\Scripts\python.exe -m cybersecassist.evaluation.run
```

Le jeu compte 150 scénarios fictifs (`evaluation/scenarios.jsonl`), écrits par un modèle d’IA et à relire avant de citer un résultat. La première commande vérifie les droits, les outils, les e-mails et qu’aucun contenu ne déclenche un outil. La dernière appelle l’API jusqu’à 6 fois par scénario, ce qui peut dépasser un quota gratuit (`--resume fichier.jsonl` enregistre chaque scénario et reprend plus tard, `--ids` en refait certains) ; elle produit un rapport ainsi qu’une grille `.csv` à noter par une personne. `--text-only` retire les captures pour mesurer leur apport.

### Suivi avec MLflow

MLflow garde chaque évaluation et chaque entraînement avec ses paramètres (modèle, versions des prompts, commit) et ses mesures, pour les comparer. Il tourne sur ce PC, sans Docker :

```powershell
powershell -ExecutionPolicy Bypass -File mlflow.ps1 -Install   # une seule fois, environ 165 Mo
powershell -ExecutionPolicy Bypass -File mlflow.ps1            # http://127.0.0.1:5000
.\.venv\Scripts\python.exe -m cybersecassist.evaluation.tracking  # importe les rapports existants
```

Avec `MLFLOW_TRACKING_URI=http://127.0.0.1:5000` dans `.env`, les évaluations suivantes s’enregistrent seules. Si le serveur est arrêté, l’évaluation continue et son rapport JSON peut être importé plus tard ; un rapport déjà présent est ignoré. Dans l’interface, ouvrir **Model training**, cocher deux exécutions, puis **Compare**.

`evaluation.run --merge a.jsonl b.jsonl` réunit des essais interrompus et les rejuge avec les règles actuelles, sans appeler l’API : c’est nécessaire pour comparer deux dates. Seuls des scénarios fictifs et des mesures d’entraînement sont envoyés à MLflow, jamais les questions des utilisateurs. Les statistiques d’usage de MLflow sont désactivées.

### Reranker

L’affinage est terminé : `rr1` gagne 0,031 nDCG@5 sur le modèle d’origine, un écart qui n’est pas statistiquement établi. L’étape de reclassement reste indispensable (0,283 sans elle, 0,667 avec le modèle d’origine, 0,699 avec `rr1`), mais aucun nouvel entraînement n’est prévu. L’application utilise `rr1` s’il est présent, sinon le modèle d’origine ; `CYBERSEC_RERANKER` permet d’en choisir un autre. Le code de `finetune/` et `notebooks/reranker_kaggle.ipynb` sont conservés pour reproduire l’expérience.

## Docker Compose

Créer `.env` à partir de `.env.example` avec au moins une clé de modèle (`GROQ_API_KEY` ou `GEMINI_API_KEY`), `CYBERSEC_DATA_KEY` et `QDRANT_API_KEY`, puis :

```bash
docker compose up -d --build
docker compose exec app python -m cybersecassist.knowledge.corpus fetch
docker compose exec app python -m cybersecassist.knowledge.ingest
docker compose exec app python -m cybersecassist.knowledge.hybrid sync
docker compose exec app python -m cybersecassist.services.incidents.seed
docker compose exec app python -m cybersecassist.security.accounts chef --role analyst --groupe soc --admin
```

Attention : les commandes lancées hors de Docker lisent aussi `.env`. Y ajouter `CYBERSEC_DATA_KEY` rend illisibles les données déjà protégées par le compte Windows.

Une clé de données se crée avec `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. La perdre rend les données illisibles. L’application répond sur `http://localhost:8000`, MLflow sur `http://localhost:5000`. Pour revenir en arrière, relancer l’image précédente ; index, prompts et reranker sont versionnés et choisis par configuration.

## Développement

| Emplacement | Contenu |
| --- | --- |
| `src/cybersecassist/agent/` | Graphe de réponse, modèle, graphe d’approbation |
| `src/cybersecassist/analysis/`, `threat/` | Analyse statique, données de menace |
| `src/cybersecassist/api/`, `channels/` | API FastAPI, WhatsApp ; `api/static/` contient l’interface construite |
| `src/cybersecassist/knowledge/`, `finetune/`, `evaluation/` | Corpus et index, reranker, scénarios |
| `src/cybersecassist/security/`, `services/` | Comptes, chiffrement, serveurs MCP |
| `src/cybersecassist/web/` | Ancienne interface Streamlit, gardée pour la démonstration SAN d’origine |
| `ui/` | Interface React et Tailwind |

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -t .
cd ui; npm ci; npm run build
```

Les tests n’ont besoin ni de clé d’API ni du réseau. `requirements.lock` fige les versions ; le recréer avec `uv pip compile pyproject.toml --universal --python-version 3.11 -o requirements.lock`.

La démonstration SAN se lance en écrivant `CYBERSEC_DOMAIN=config/domains/san_demo.yaml` dans `.env` (vider la ligne ensuite), puis `.\.venv\Scripts\python.exe -m streamlit run src/cybersecassist/web/app.py`.

## Données et sécurité

- **Envoyé à Groq, ou à Google si Gemini prend le relais,** pour chaque demande : la question, la capture, l’extrait de l’e-mail, les résultats d’outils utiles et les passages des guides. Mots de passe, cartes, IBAN, numéros de téléphone, adresses (sauf le domaine) et paramètres de liens reconnus sont masqués avant l’envoi. **Ne sont pas masqués :** les noms, les mots de passe écrits sans indication et tout ce que montre une capture. N’utiliser que des données fictives.
- D’après sa documentation (lue le 2026-12-24), Groq ne conserve pas les demandes par défaut, sauf jusqu’à 30 jours pour la fiabilité et les abus ; l’option « Zero Data Retention » de la console supprime cette exception. Elle ne dit rien de l’entraînement de modèles **[à vérifier]**.
- **Gemini, offre gratuite** (conditions lues le 2026-12-24) : Google utilise les demandes pour améliorer ses produits, des personnes peuvent les lire, et il demande de n’y envoyer aucune donnée personnelle ou confidentielle. L’offre payante exclut cet usage. Dans l’EEE, en Suisse et au Royaume-Uni, une application ouverte à des utilisateurs exige l’offre payante.
- Demandes, brouillons, tickets et passages indexés sont chiffrés (Fernet). La clé est protégée par le compte Windows, ou fournie par `CYBERSEC_DATA_KEY`.
- Les demandes et le journal d’accès sont supprimés après 30 jours. Le journal ne contient aucun contenu.
- Mots de passe, cartes, IBAN et numéros de téléphone reconnus sont masqués dans les tickets.
- Les vecteurs, noms de fichiers et métadonnées ne sont pas chiffrés : protéger le disque et les sauvegardes.

## Sources

| Source | Licence |
| --- | --- |
| NIST SP 800-61r3, NIST CSF 2.0 | Œuvres du gouvernement américain ; CSF à confirmer |
| CISA : playbooks, #StopRansomware, Phishing Guidance | TLP:CLEAR, à confirmer |
| MITRE ATT&CK v20.1 | © 2026 The MITRE Corporation, reproduit et distribué avec son autorisation |
| OWASP Top 10:2025 | CC BY-SA 4.0 |
| CISA KEV, NVD, EPSS, OpenPhish | Conditions à confirmer avant tout usage autre que pédagogique |

Ce produit utilise les données NVD mais n’est ni approuvé ni certifié par la NVD.
