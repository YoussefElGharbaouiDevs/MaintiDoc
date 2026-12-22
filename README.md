# CyberSecAssist

Assistant de réponse aux incidents de cybersécurité pour les employés et les analystes. Il accepte une question, un e-mail suspect (texte ou `.eml`), une capture d’écran, une adresse ou un numéro CVE, par l’application web ou WhatsApp. Il répond avec des étapes sourcées (NIST, CISA, MITRE ATT&CK, OWASP), propose une catégorie et une gravité, et prépare un ticket qu’un analyste doit approuver.

L’assistant conseille ; il n’agit jamais sur un système, n’ouvre aucun lien et n’exécute aucune pièce jointe. Tout le traitement est local, sauf les échanges WhatsApp, qui passent par Meta.

[Conception](docs/design.md) · [Limites et risques](docs/limits.md) · [Sujet du cours](docs/course/brief_v2.pdf)

## Installer et lancer (Windows)

Prérequis : [Ollama](https://ollama.com), environ 15 Go libres et 16 Go de mémoire. Dans PowerShell, depuis ce dossier :

```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1
```

Le script installe Python et les dépendances, télécharge le modèle, les guides et les données de menace, crée l’entreprise fictive, construit l’index puis ouvre `http://localhost:8000`. La première indexation prend une à deux heures sur CPU ; interrompue, elle reprend au même endroit. Si `data.zip` (reranker affiné) est dans Téléchargements, il est installé.

Les fois suivantes : `powershell -ExecutionPolicy Bypass -File start.ps1`.

Le premier compte créé depuis la machine devient administrateur et analyste du groupe `soc`. Les suivants attendent son accord dans **Réglages**. Sur un serveur, créer l’administrateur en ligne de commande :

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.security.accounts chef --role analyst --groupe soc --admin
```

## Fonctionnement

1. **Analyse statique** (`analysis/`) : en-têtes, liens, pièces jointes (nom, taille, empreinte), texte caché, consignes adressées à l’assistant.
2. **Lecture de la capture** par le modèle, si une image est jointe.
3. **Tri** : incident ou question, catégorie, impact, étendue. La gravité vient d’une grille fixe (`analysis/severity.py`), jamais du modèle.
4. **Outils MCP** (`services/incidents/server.py`) choisis par des règles : NVD, KEV, EPSS, adresses, exposition d’un équipement, historique, tickets ouverts.
5. **Recherche** hybride dans les guides et reclassement (`knowledge/hybrid.py`).
6. **Réponse**, puis **vérification** par les seules sources citées. En cas d’échec, un second essai remplace les passages refusés.

| Limite par demande | Valeur |
| --- | --- |
| Lectures MCP | 3, plus la création du ticket après approbation |
| Appels au modèle | 6 |
| Durée | 360 s au plus ; objectif du sujet : 60 s |
| Demandes par compte | 20 par heure |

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

1. Définir `WHATSAPP_ACCESS_TOKEN`, `WHATSAPP_PHONE_NUMBER_ID`, `WHATSAPP_APP_SECRET`, `WHATSAPP_VERIFY_TOKEN` et `CYBERSEC_PUBLIC_URL`.
2. Chez Meta, déclarer `https://<adresse>/channels/whatsapp/webhook` et le champ `messages`.
3. Chaque personne ouvre **Réglages › WhatsApp** et envoie le code affiché au numéro du service.

N’exposer que ce chemin si l’interface doit rester interne. Vérifier la version de l’API Graph (`WHATSAPP_GRAPH_VERSION`, `v23.0` par défaut) dans la documentation de Meta.

## Évaluation

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.evaluation.run --without-model
.\.venv\Scripts\python.exe -m cybersecassist.evaluation.run --category screenshot --limit 5
.\.venv\Scripts\python.exe -m cybersecassist.evaluation.run
```

Le jeu compte 150 scénarios fictifs (`evaluation/scenarios.jsonl`), écrits par un modèle d’IA et à relire avant de citer un résultat. La première commande vérifie les droits, les outils, les e-mails et qu’aucun contenu ne déclenche un outil. La dernière prend plusieurs heures sur CPU et produit un rapport ainsi qu’une grille `.csv` à noter par une personne. `--text-only` retire les captures pour mesurer leur apport.

### Reranker

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.finetune.dataset rebuild     # rr2 : questions de rr1, négatifs équilibrés
.\.venv\Scripts\python.exe -m cybersecassist.finetune.train
.\.venv\Scripts\python.exe -m cybersecassist.finetune.evaluate --split validation --model data\models\reranker-rr2-<date>
```

Choisir un modèle sur la validation seulement. Ensuite, préparer et relire un test neuf, puis le mesurer une seule fois :

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.finetune.dataset heldout
$env:CYBERSEC_REVIEW_DIR = "data\finetune\heldout1"
.\.venv\Scripts\python.exe -m streamlit run src/cybersecassist/finetune/review.py
.\.venv\Scripts\python.exe -m cybersecassist.finetune.evaluate --split test --data data\finetune\heldout1 --model data\models\reranker-rr2-<date>
```

`CYBERSEC_RERANKER` choisit le modèle utilisé par l’application. L’entraînement fonctionne aussi sur Kaggle avec `notebooks/reranker_kaggle.ipynb`, à partir d’une archive du code et de `data/finetune/rr2` :

```bash
mkdir -p data/kaggle
git archive --format=zip -o data/kaggle/cybersecassist-rr2.zip --prefix=rr2/ --add-file=data/finetune/rr2/triplets.jsonl --add-file=data/finetune/rr2/reviews.jsonl --add-file=data/finetune/rr2/dataset.json --prefix=code/ HEAD src config
```

## Docker Compose

Créer `.env` à partir de `.env.example` avec au moins `CYBERSEC_DATA_KEY` et `QDRANT_API_KEY`, puis :

```bash
docker compose up -d --build
docker compose exec ollama ollama pull qwen3.5:4b
docker compose exec app python -m cybersecassist.knowledge.corpus fetch
docker compose exec app python -m cybersecassist.knowledge.ingest
docker compose exec app python -m cybersecassist.knowledge.hybrid sync
docker compose exec app python -m cybersecassist.services.incidents.seed
docker compose exec app python -m cybersecassist.security.accounts chef --role analyst --groupe soc --admin
```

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

Les tests n’ont besoin ni d’Ollama ni du réseau. `requirements.lock` fige les versions ; le recréer avec `uv pip compile pyproject.toml --universal --python-version 3.11 -o requirements.lock`.

La démonstration SAN se lance avec `$env:CYBERSEC_DOMAIN='config/domains/san_demo.yaml'` puis `.\.venv\Scripts\python.exe -m streamlit run src/cybersecassist/web/app.py`.

## Données et sécurité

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
