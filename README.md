# CyberSecAssist · prototype issu de MaintiDoc

CyberSecAssist est un assistant RAG multimodal et agentique pour la réponse aux incidents de cybersécurité ; la conception figure dans [docs/design.md](docs/design.md). Le code reprend le prototype MaintiDoc. L’application Streamlit répond à une question en français ou en anglais, avec une capture d’écran facultative, à partir des guides NIST, CISA, OWASP et de MITRE ATT&CK, et affiche les passages cités. L’historique des incidents et les tickets ne sont pas encore disponibles (phase 3). L’ancienne démonstration SAN (manuel PDF et service de maintenance fictif) reste utilisable en définissant `$env:CYBERSEC_DOMAIN='config/domains/san_demo.yaml'` avant de lancer l’application.

## Organisation du dépôt

| Emplacement | Contenu |
| --- | --- |
| `src/cybersecassist/` | Paquet Python, installé avec `pip install -e .`. |
| `src/cybersecassist/settings.py` | Chemins du projet et variables d’environnement `CYBERSEC_*`. Les anciens noms `MAINTIDOC_*` restent lus pendant la transition. |
| `src/cybersecassist/security/` | Comptes, sessions et droits (`accounts.py`), inscriptions (`signup.py`), chiffrement (`vault.py`). |
| `src/cybersecassist/knowledge/` | Extraction PDF (`extraction.py`), index Qdrant (`retrieval.py`), archive et droits des documents (`sources.py`). |
| `src/cybersecassist/agent/` | Sorties structurées (`schemas.py`), appels au modèle (`model.py`), graphe LangGraph (`graph.py`). |
| `src/cybersecassist/services/maintenance/` | Service MCP de démonstration SAN : registre (`store.py`), serveur (`server.py`), client (`client.py`). |
| `src/cybersecassist/web/` | Interface Streamlit (`app.py`), recherche dans le corpus (`corpus_source.py`) ou dans un manuel PDF (`manual_source.py`), gestion des comptes (`accounts_ui.py`). |
| `config/domains/` | Domaines : groupe, libellés, versions des prompts et, facultatifs, manuel PDF et service MCP. `cybersec.yaml` est actif par défaut ; `CYBERSEC_DOMAIN` permet d’en choisir un autre (`san_demo.yaml`). |
| `prompts/` | Prompts versionnés (`intent_v1`, `answer_cybersec_v1`, `evidence_check_v1`, `boundary_v1` ; `plan_v1` et `answer_v1` pour la démonstration SAN). Chaque réponse affiche les versions utilisées. |
| `corpus/` | `manifest.yaml` : sources du corpus CyberSecAssist (URL, version, licence, SHA-256), et documents fournis avec le dépôt (`san_demo/` : manuel SAN pédagogique). |
| `evaluation/` | Questions d’incident et passages attendus, écrits par un modèle d’IA, à relire. |
| `notebooks/` | Notebook de référence du professeur. |
| `tests/` | Tests par domaine : recherche, workflow, service MCP, sécurité, inscription, configuration. `fixtures.py` contient les modèles déterministes. |
| `docs/` | Conception (`design.md`), sujet du cours (`course/`), schémas de l’ancien prototype (`legacy/maintidoc/`). |
| `data/` | Données locales créées à l’exécution et exclues de Git. |
| `.env.example` | Liste des variables d’environnement reconnues. |

## Démarrer sous Windows

Depuis ce dossier, avec Python 3.11 et uv :

```powershell
uv venv --python 3.11 .venv
uv pip install --python .venv/Scripts/python.exe -e .
.\.venv\Scripts\python.exe -m streamlit run src/cybersecassist/web/app.py
```

Dans le navigateur, choisir **Créer un compte**, saisir un identifiant et confirmer le mot de passe. Sur une installation locale vide, ce premier compte devient `analyst` du groupe `soc` et gère les inscriptions. Les utilisateurs suivants soumettent une demande. Dans la barre latérale, l’administrateur ouvre **Inscriptions en attente**, attribue le rôle et le groupe, puis approuve la demande. L’utilisateur peut alors se connecter.

Si des comptes existaient déjà avant cette mise à jour, l’opérateur utilise une seule fois le sélecteur de fichier intégré pour établir qui gère les inscriptions. Pour conserver son compte actuel, il se connecte et ouvre **Activer la gestion des comptes**. Pour créer un nouveau compte administrateur, il ouvre **Créer un compte → Configurer le premier administrateur**. Il sélectionne le fichier local `data/activation-cybersecassist.txt` à l’emplacement affiché. Le fichier est supprimé après activation.

Avant la première question, télécharger, découper et indexer le corpus (section suivante). La première indexation télécharge les modèles de recherche publics dans `data/huggingface` (plusieurs Go). Les prochaines recherches réutilisent les poids et les vecteurs locaux.

Après téléchargement de tous les poids, définir `$env:HF_HUB_OFFLINE='1'` dans PowerShell avant de lancer Streamlit pour travailler hors connexion.

Pour générer et vérifier les réponses, démarrer Ollama sur la machine et installer le modèle vision-langage proposé avec `ollama pull qwen3.5:4b` (3,3 Go, licence Apache 2.0). Utiliser « Tester Ollama » dans la barre latérale. Le mode « réflexion » de Qwen 3.5 est désactivé pour les sorties JSON, ce qui évite plusieurs minutes de raisonnement sur CPU. `CYBERSEC_MODEL` sélectionne un autre modèle installé (l’ancien `qwen2.5vl:3b` fonctionne toujours) et `CYBERSEC_OLLAMA_HOST` un serveur Ollama distant, à garder sur un réseau privé : Ollama n’a pas d’authentification. [Ollama pour Windows](https://docs.ollama.com/windows) · [Fiche du modèle](https://ollama.com/library/qwen3.5:4b)

## Corpus CyberSecAssist

Les documents de référence ne sont pas stockés dans Git. `corpus/manifest.yaml` décrit chaque source : éditeur, version, licence, mention d’attribution, URL et empreinte SHA-256 de chaque fichier. Pour les télécharger dans `data/corpus/` (environ 60 Mo, `curl` requis) :

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.knowledge.corpus fetch
.\.venv\Scripts\python.exe -m cybersecassist.knowledge.corpus verify
```

Un fichier dont l’empreinte diffère du manifeste est refusé et supprimé. Pour ajouter une source, vérifier d’abord sa licence, créer son entrée sans `sha256`, puis lancer `fetch --record --only <id>`. `licence_status` indique si la licence a été lue dans la source elle-même (`verified`) ou reste à confirmer (`to_verify`).

Pour découper ces sources en fragments indexables dans `data/ingested/<source>/` :

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.knowledge.ingest
```

Chaque fragment porte les métadonnées de la conception (§6) : source, éditeur, version, date, licence et attribution, section, page, empreinte du fichier. Les PDF donnent des passages par section (d’après le sommaire), des lignes de tableau avec leurs en-têtes et des figures ; OWASP donne des passages et des lignes de tableau ; ATT&CK donne une fiche par technique, ses mesures d’atténuation et ses stratégies de détection. Les en-têtes et pieds de page répétés sont retirés. La commande ne refait le travail que si un fichier ou la version de découpage change ; un fichier modifié depuis son téléchargement est refusé.

Pour indexer ces fragments dans Qdrant (`data/corpus_qdrant/`, ou le serveur `QDRANT_URL`) puis tester une question :

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.knowledge.hybrid sync
.\.venv\Scripts\python.exe -m cybersecassist.knowledge.hybrid search "How do I contain a ransomware infection?"
```

La recherche est hybride : BGE-M3 produit en une passe un vecteur dense et un vecteur sparse (poids lexicaux appris, `sparse_linear.pt` de la révision `5617a9f` du modèle), fusionnés par RRF dans Qdrant. Un identifiant ATT&CK cité (`T1566.001`, `M1017`) ramène directement sa fiche. Les guides et ATT&CK (trois quarts du corpus) fournissent des candidats séparément, pour qu’ATT&CK n’évince pas les procédures. L’ordre final est celui du cross-encoder affiné (`data/models/reranker-rr1-20261219T165929Z`), ou du modèle d’origine si ce dossier est absent ; `CYBERSEC_RERANKER` permet d’en choisir un autre ; au plus deux fragments par section et quatre par source sont gardés. La première indexation complète prend environ 80 minutes sur CPU. Les figures (CLIP) n’accompagnent une réponse que si leur section figure parmi les preuves. Quand la question décrit un incident en cours (« j’ai cliqué sur un lien… »), le modèle le reconnaît et la recherche se limite aux procédures des guides ; le bouton « Rechercher sans générer » n’applique pas cette détection. Un filtre limite les résultats aux groupes autorisés ; le corpus public porte le groupe `all`. `sync` ne réindexe qu’une source dont l’ingestion a changé et retire les anciennes révisions. Avec l’index local, un seul programme à la fois peut l’ouvrir : arrêter l’application avant `sync` ou `search`.

### Données d’affinage du reranker

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.finetune.dataset all
.\.venv\Scripts\python.exe -m streamlit run src/cybersecassist/finetune/review.py
```

`all` choisit environ 700 passages, fait écrire par le modèle local une question anglaise et une française pour chacun (environ 2 heures sur CPU, reprise possible après interruption), puis ajoute les négatifs difficiles et, pour la validation et le test, les candidats de la recherche hybride. Le résultat, dans `data/finetune/rr1/`, ne dépend plus de l’index : l’entraînement peut se faire sur une autre machine. La page de relecture présente toutes les questions de validation et de test et un cinquième des questions d’entraînement ; chaque décision est enregistrée avec le nom du relecteur. La relecture de `rr1` a été faite par un modèle d’IA (Claude Opus 5.5), pas par une personne : toutes les questions ont été lues, entraînement compris, et 17 % des questions d’entraînement ont été rejetées (voir `docs/design.md`, §12).

### Affinage et comparaison du reranker

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.finetune.train
.\.venv\Scripts\python.exe -m cybersecassist.finetune.evaluate --model data\models\reranker-rr1-<date>
```

`train` affine `cross-encoder/mmarco-mMiniLMv2-L12-H384-v1` (révision figée) avec une boucle PyTorch : un positif et trois négatifs difficiles par question, sélection de l’époque par nDCG@5 de validation, le modèle d’origine comptant comme époque 0. Le modèle et sa fiche (`reranker_card.json` : modèle de base, empreinte des données, paramètres, métriques par époque) vont dans `data/models/`. `evaluate` compare sur le test l’ordre hybride seul, le reranker d’origine et le reranker affiné, seuls et fusionnés avec le rang des candidats (ancien classement de l’application) (nDCG@5, MRR@10, Recall@5, par langue et par source, écart apparié avec intervalle à 95 %). Chaque exécution est enregistrée dans `data/finetune/runs/`. Sans relecture de la validation et du test, les deux commandes refusent de tourner ; `--unreviewed` permet un essai, marqué provisoire.

**Sur une machine avec GPU NVIDIA.** Copier le dépôt et le dossier `data/finetune/rr1/` (le corpus et l’index ne sont pas nécessaires), puis :

```powershell
uv venv --python 3.11
uv pip install --python .venv\Scripts\python.exe torch --index-url https://download.pytorch.org/whl/cu128
uv pip install --python .venv\Scripts\python.exe -e .
.\.venv\Scripts\python.exe -c "import torch; print(torch.cuda.is_available(), torch.cuda.get_device_name(0))"
```

L’index `cu128` est un exemple **[à vérifier]** : prendre celui que pytorch.org indique pour la version de torch et le pilote installés. Le GPU est utilisé automatiquement (bf16 sur les cartes récentes). Le reranker de base (environ 470 Mo) se télécharge au premier lancement, ou se copie depuis `data/huggingface/` du portable avec `HF_HOME` pointant vers ce dossier. Rapporter ensuite le dossier du modèle et `data/finetune/runs/` sur le portable : le modèle tourne sur CPU sans changement.

**Sur Kaggle (GPU gratuit).** Depuis Git Bash, créer l’archive à envoyer : le code de `src/` suivi par git et les données relues, sans `.env` ni clé.

```bash
mkdir -p data/kaggle
git archive --format=zip -o data/kaggle/cybersecassist-rr1.zip --prefix=rr1/ --add-file=data/finetune/rr1/triplets.jsonl --add-file=data/finetune/rr1/reviews.jsonl --add-file=data/finetune/rr1/dataset.json --prefix=code/ HEAD src
```

Sur Kaggle : créer un jeu de données **privé** avec cette archive, importer `notebooks/reranker_kaggle.ipynb`, ajouter le jeu de données au notebook, choisir le GPU T4, activer Internet, puis « Run All ». Le notebook installe seulement les paquets manquants, entraîne, évalue sur le test et crée `resultats_reranker.zip`, à extraire dans `data/`. Le T4 ne gère pas bf16 nativement : l’entraînement s’y fait en précision normale.

| Source | Version | Licence |
| --- | --- | --- |
| NIST SP 800-61 Rev. 3 | Avril 2025 | Non soumis au droit d’auteur aux États-Unis ; attribution demandée |
| NIST CSF 2.0 (CSWP 29) | Février 2024 | Œuvre du gouvernement fédéral américain, à confirmer |
| CISA, playbooks de réponse aux incidents et aux vulnérabilités | 2021 (TLP:CLEAR) | TLP:CLEAR, diffusion libre sous réserve du droit d’auteur, à confirmer |
| CISA, #StopRansomware Guide | Octobre 2023 | Idem |
| CISA, Phishing Guidance | Octobre 2023 | Idem |
| MITRE ATT&CK Enterprise (STIX 2.1) | v20.1 | Licence MITRE : usage libre, reproduire la mention de copyright et `LICENSE.txt` |
| OWASP Top 10:2025 (anglais) | 2025 | CC BY-SA 4.0 |

## Les cinq parties

Les chemins du tableau sont relatifs à `src/cybersecassist/`.

| Partie | Fichiers | Fonctionnement |
| --- | --- | --- |
| 1. Stockage vectoriel | `knowledge/retrieval.py` | Deux collections Qdrant persistantes stockent les vecteurs texte et image. Chaque élément conserve le document, son empreinte, la page, le type et son identifiant. Une réimportation identique réutilise les points. Une modification crée une révision isolée. La recherche porte sur la révision du manuel sélectionné. |
| 2. Recherche multimodale | `knowledge/extraction.py`, `knowledge/retrieval.py`, `agent/graph.py` | Extraction de passages, lignes de tableaux avec leurs en-têtes, images originales et OCR facultatif. BGE-M3 recherche le texte, un cross-encoder multilingue reclasse les résultats, et CLIP recherche les figures à partir du français ou d’une photo. La fusion RRF regroupe les rangs par page. Le code contrôle les références et demande au modèle de vérifier les affirmations avec les seules sources citées. Ce second avis reste à évaluer humainement. |
| 3. Orchestration | `agent/`, `web/app.py` | Le graphe LangGraph planifie les lectures, consulte les outils utiles, recherche les preuves, génère puis vérifie. Une réponse insuffisamment étayée déclenche au plus une recherche élargie. Le graphe peut demander une précision, terminer ou suspendre un brouillon pour approbation. LangChain prépare le contexte transmis au modèle. |
| 4. MCP et tickets | `services/maintenance/` | Le client lance un serveur MCP local en stdio. Il expose `get_equipment_history`, `get_open_tickets` et `create_ticket`. SQLite conserve les tickets et lie chaque approbation à la session, à l’équipement, au titre et à la description exacts. Rejouer une approbation renvoie le même numéro de ticket. |
| 5. Sécurité et gouvernance | `security/`, `knowledge/sources.py`, `services/maintenance/store.py` | Authentification, rôles et groupes, contrôle serveur, chiffrement et journal minimal. |

Le mode Qdrant embarqué convient à une application Streamlit locale. Les PDF indexés sont archivés dans `data/manuals.sqlite`. La liste « Manuel à consulter » permet de rouvrir une révision après redémarrage. Pour utiliser un serveur Qdrant existant, définir `QDRANT_URL` avant de démarrer l’application. Les vecteurs sont alors écrits sur ce serveur. L’option OCR utilise le moteur intégré à PyMuPDF et les fichiers `fra.traineddata` et `eng.traineddata` dans `data/tessdata`, ou une installation Tesseract configurée via `TESSDATA_PREFIX`. [Fichiers de langue officiels](https://github.com/tesseract-ocr/tessdata_fast)

## Scénario à montrer au professeur

1. Lancer « Indexer et rechercher » avec « Que signifie AL-01 sur le SAN-LAB 2000 ? ». Comparer les preuves à la page 5 du manuel. Le tableau associe AL-01 à un chemin Fibre Channel dégradé.
2. Demander « Que signifie AL-01 ? Consulte les interventions sur la fabric A et prépare un ticket. » Générer la réponse et examiner ses références ainsi que la lecture MCP. L’incident historique correspondant est INC-104.
3. Examiner le titre, l’équipement et la description du brouillon. Vérifier les tickets ouverts avant l’approbation, approuver le contenu affiché, puis consulter à nouveau la liste.
4. Essayer « Quelle est la cause exacte de ce voyant orange ? » avec une photo sans code lisible. Vérifier que la réponse demande une précision et comparer son interprétation à la figure 04.

Sur CPU, la génération et la vérification avec une figure peuvent prendre plusieurs minutes. Les figures originales restent disponibles dans l’interface. Le modèle reçoit une copie redimensionnée. Pour une question textuelle demandant la définition d’un code exact, le graphe reproduit directement la ligne du tableau. Cette lecture exige une seule ligne correspondante parmi les preuves et vérifie sur la couverture tout équipement nommé dans la question. Les questions accompagnées d’une photo passent par le modèle vision-langage.

Les quatre incidents historiques proviennent de la page 7 du manuel. Les tickets ouverts sont ceux créés dans la démonstration. Le registre SQLite persiste après redémarrage. La session Streamlit conserve le brouillon en attente tant qu’elle reste active. La session authentifiée représente un compte local avec un rôle et un groupe.

## Partie 5 — Comptes, documents et confidentialité

Le service écoute sur la boucle locale. Les inscriptions et leur validation se font depuis le navigateur. Choisir des identifiants fictifs et un mot de passe distinct d’au moins 12 caractères.

| Droit | `employee` | `analyst` |
| --- | --- | --- |
| Lire, rechercher et télécharger les manuels attribués à son groupe | Oui | Oui |
| Importer un document pour son groupe | — | Oui |
| Lire l’historique et les tickets du SAN-LAB-2000 | Groupe `san` | Groupe `san` |
| Approuver puis créer un ticket du SAN-LAB-2000 | — | Groupe `san` |

Les commandes suivantes restent disponibles pour l’administration locale :

```powershell
.\.venv\Scripts\python.exe -m cybersecassist.security.accounts lecteur1 --role employee --groupe san
.\.venv\Scripts\python.exe -m cybersecassist.security.accounts atelier1 --role analyst --groupe atelier
.\.venv\Scripts\python.exe -m cybersecassist.knowledge.sources liste
```

Pour modifier un mot de passe, un groupe ou un rôle, relancer la commande de création avec le même identifiant. Les sessions de ce compte sont révoquées. Pour le désactiver, utiliser `python -m cybersecassist.security.accounts lecteur1 --desactiver`. L’application conserve l’empreinte PBKDF2-HMAC-SHA256 avec sel individuel et 600 000 itérations. Cinq échecs consécutifs bloquent la connexion du compte pendant cinq minutes. Les sessions expirent après huit heures et sont révoquées à la déconnexion. Les anciens rôles `lecteur` et `technicien` sont convertis automatiquement en `employee` et `analyst` à l’ouverture de la base. [Stockage des mots de passe, OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

**Manuels existants.** Le manuel pédagogique fourni est attribué au groupe `san`. Les archives antérieures restent accessibles à l’opérateur avec `python -m cybersecassist.knowledge.sources liste`. Pour rendre une révision visible à un groupe, utiliser `python -m cybersecassist.knowledge.sources attribuer "nom.pdf" EMPREINTE_SHA256 groupe`. Pour retirer cette attribution, utiliser `python -m cybersecassist.knowledge.sources retirer "nom.pdf" EMPREINTE_SHA256 groupe`. Chaque nouvelle importation appartient au groupe du compte `analyst` qui l’importe. Le catalogue contrôle l’accès avant extraction, recherche et affichage. Le filtre Qdrant sélectionne une révision propre au groupe. L’ancien index est reconstruit au premier usage. Comme pour tout téléchargement, un utilisateur peut conserver un fichier déjà reçu.

**Journal et secrets.** `data/security.sqlite` conserve l’heure, l’identifiant technique du compte, le type d’événement et la décision. Le journal est limité à 30 jours et purgé à l’écriture du prochain événement. Le corps des documents, questions, photos, réponses, tickets et jetons est exclu du journal applicatif. Pour inspecter les événements localement, lire `SELECT datetime(ts,'unixepoch'), uid, action, allowed FROM audit ORDER BY rowid DESC LIMIT 25`. Les jetons d’accès et d’approbation sont aléatoires et stockés par empreinte. Le serveur MCP relit les droits du compte à chaque appel. Les traces LangSmith sont désactivées pendant l’exécution du graphe.

**Chiffrement.** Les PDF nouvellement archivés, les contenus des points des nouveaux index et le titre et la description des nouveaux tickets sont chiffrés avec Fernet. Sur Windows, DPAPI protège la clé pour le compte Windows qui exécute l’application. Sauvegarder `data/vault.sqlite` avec les données et prévoir la restauration du profil Windows associé. Autre possibilité, obligatoire hors Windows : injecter dès la première exécution une clé Fernet valide dans `CYBERSEC_DATA_KEY` depuis un gestionnaire de secrets. Garder la même clé pour relire les données. Pour Qdrant distant utiliser HTTPS et injecter `QDRANT_API_KEY` si nécessaire. Les noms de fichiers, vecteurs numériques, anciennes données et sauvegardes peuvent encore être lisibles sur disque. Protéger le volume et les sauvegardes, restreindre les droits système au compte opérateur et appliquer la durée de conservation du projet. Utiliser des données fictives ou anonymisées pour la démonstration.

**Sources non fiables et budgets.** Le plan des outils précède la lecture des PDF, de l’OCR et des résultats MCP. Ces données restent dans le contexte documentaire. Le modèle de réponse dispose uniquement du catalogue des preuves et des images autorisées. La création d’un ticket exige une approbation explicite même si une source contient une consigne. Une seule génération est admise par processus, avec au plus 20 générations et 60 recherches manuelles par compte sur une heure glissante. Le graphe limite les lectures MCP à deux et la création à un appel par parcours nominal. L’inférence est bornée en appels, contexte, tokens et dimensions d’image. Le budget des appels Ollama est fixé à 360 secondes pour ce prototype CPU ; les opérations d’extraction ou d’encodage déjà lancées ne sont pas interrompues par cette limite. Les 60 secondes proposées dans le sujet restent une cible de performance à évaluer.

**Démonstration.** Importer un PDF avec le compte `analyst` du groupe `atelier`. Se déconnecter et vérifier que le compte `employee` du groupe `san` ne voit que ses révisions autorisées. Vérifier qu’il peut lire l’historique et n’a pas accès à l’approbation. Les tests ci-dessous exercent aussi les refus côté serveur avec de vraies sessions et un vrai sous-processus MCP.

## Vérification

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -t . -v
```

Les tests utilisent des bases temporaires, de vrais Qdrant, LangGraph et échanges MCP, ainsi que des sorties de modèle déterministes. Ils vérifient la persistance, l’isolation des révisions, la sélection des preuves, la clarification, les approbations et la protection contre les doublons. La qualité des réponses du modèle se vérifie séparément sur les questions du manuel.
