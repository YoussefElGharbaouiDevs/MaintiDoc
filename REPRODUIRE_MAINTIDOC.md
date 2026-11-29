# Consignes pour construire MaintiDoc

Tu es chargé de **construire et tester une application Python exécutable**. Travaille dans le dossier du projet. Crée les fichiers, installe les dépendances dans un environnement local si tu peux exécuter des commandes, lance les tests et corrige les erreurs. Si tu disposes uniquement d’un chat, fournis le contenu complet de chaque fichier et les commandes de lancement. Le livrable attendu est une application que l’équipe peut lancer et présenter à son professeur.

## Résultat attendu

Construis **MaintiDoc**, un assistant documentaire en français pour les techniciens d’une baie de stockage fictive, le **SAN-LAB 2000**. Un technicien pose une question, ajoute éventuellement une photo, consulte les extraits et les figures du manuel, puis reçoit une réponse sourcée ou une demande de précision. Il peut consulter les interventions passées et approuver un ticket. L’assistant agit uniquement sur le registre de maintenance de démonstration.

Reproduis les **parties 1 à 5** : stockage vectoriel, recherche multimodale, orchestration LangGraph, outils MCP, sécurité et gouvernance. La cible est une application locale avec authentification, rôles et groupes. Les parties 6 et 7 (évaluation approfondie, fine-tuning et déploiement) sont des travaux ultérieurs.

### Matériel de départ

- Si le fichier `Manuel_Maintenance_SAN_Projet_Integrateur.pdf` est fourni, garde-le intact et charge-le par défaut pour un utilisateur authentifié du groupe `san`. C’est le document de référence pour reproduire les pages, figures et citations de la démonstration.
- Si le notebook `MaintiDoc_SAN_Qwen3_8_JSON_c.ipynb` ou une première version de `app.py` accompagne ce document, réutilise les composants utiles. Les consignes ci-dessous suffisent pour construire l’application depuis un dossier vide.
- Si tu reçois uniquement ce Markdown, rends l’importation de tout PDF fonctionnelle. Pour les tests, génère un petit PDF **explicitement étiqueté comme jeu d’essai synthétique**. Place le nom de l’équipement sur la couverture, une table à bordures et une image légendée `FIG-04 : Voyants du simulateur` en page 5. Utilise les lignes d’alarme données plus bas. Indique dans ton bilan que la reproduction sur le manuel original reste à vérifier quand il sera disponible.

## Organisation des fichiers

| Fichier | Responsabilité |
| --- | --- |
| `app.py` | Interface Streamlit en français, sélection de la révision, recherche, génération, consultation et approbation. |
| `extraction.py` | Extraction PyMuPDF du texte, des tableaux, des images et OCR facultatif. |
| `manuals.py` | Archivage des PDF et ouverture des révisions avec SQLite. |
| `retrieval.py` | Encodeurs, collections Qdrant, recherche, reclassement et sélection des preuves. |
| `workflow.py` | Graphe LangGraph, appels Ollama, schémas Pydantic et vérification des citations. |
| `maintenance.py` | Historique fictif, autorisations de démonstration, transactions d’approbation et tickets. |
| `maintenance_server.py` et `maintenance_client.py` | Serveur MCP, client MCP et échanges par le transport stdio. |
| `test_roadmap.py`, `requirements.txt`, `README.md`, `.gitignore` | Tests reproductibles, installation, démonstration en français et exclusion des données locales. |

## Partie 1 — Conserver les sources et les vecteurs

1. Avec **PyMuPDF**, numérote les pages à partir de 1. Extrais le texte trié, les tableaux avec leurs en-têtes et les images intégrées. Déduplique les images par référence sur chaque page et écarte celles de moins de 120 pixels de large ou 85 pixels de haut. Conserve les images originales pour l’affichage. Associe une légende telle que `FIG-04` à l’image quand la page contient une seule image retenue et une seule légende correspondante.
2. Attribue des identifiants stables aux éléments. Exemple : `P05-TAB01-R1` désigne la première ligne de données du premier tableau de la page 5. Indexe une ligne à la fois avec ses en-têtes, par exemple `Code: AL-01 | Etat: Orange | Signification: Chemin FC dégradé`. Découpe le texte en passages de 1 200 caractères au plus, avec un pas de 1 000.
3. Utilise **Qdrant embarqué** dans `data/qdrant`. Crée les collections `maintidoc_text` et `maintidoc_image` avec des vecteurs normalisés et la distance cosinus. Permets de choisir un serveur existant avec `QDRANT_URL`. Chaque point garde le document, son empreinte, la révision de l’index, le numéro de page, le type et l’identifiant de l’élément. Garde les octets des images hors du payload Qdrant.
4. Calcule le SHA-256 du PDF. Dérive la version de l’index du nom, du SHA-256, du groupe autorisé, de l’option OCR et d’un numéro de version du traitement. Dérive un UUID déterministe de la version et de l’identifiant d’élément. Réutilise un index complet ; après une interruption, reprends avec des écritures par lots en `upsert`. Filtre **chaque recherche** sur la version active. Dans Streamlit, partage un client Qdrant embarqué par processus et protège les écritures concurrentes.
5. Archive les octets du PDF dans `data/manuals.sqlite`. Déduplique le contenu par empreinte et conserve les associations nom–empreinte. Après redémarrage, le technicien doit pouvoir rouvrir une ancienne révision et télécharger le PDF cité.

## Partie 2 — Trouver et présenter les preuves

Utilise ces modèles sur CPU. Charge-les à la demande et libère l’encodeur précédent lors d’un changement de modèle pour limiter la consommation mémoire.

| Usage | Modèle |
| --- | --- |
| Recherche dans les textes, lignes de tableaux et OCR | `BAAI/bge-m3` |
| Reclassement des couples question–passage | `cross-encoder/mmarco-mMiniLMv2-L12-H384-v1` |
| Encodage des figures du manuel et de la photo du technicien | `sentence-transformers/clip-ViT-B-32` |
| Recherche de figures avec une question en français | `sentence-transformers/clip-ViT-B-32-multilingual-v1` |

- Cherche les **10 meilleurs candidats** par branche au premier passage. Reclasse les candidats textuels avec le cross-encoder. Parmi les lignes candidates, repère celles dont la première colonne correspond exactement à un identifiant écrit dans la question, comme `AL-01`.
- Pour les figures, encode la précision visuelle saisie ou, à défaut, la question en français. Si une photo est fournie, lance également une recherche image–image. La photo du technicien constitue une observation distincte des figures du manuel.
- Fusionne **par page** le classement textuel, les correspondances exactes et les classements visuels avec Reciprocal Rank Fusion. Pour chaque branche, une page contribue une seule fois avec `1 / (60 + premier_rang)`, rangs à partir de 1. Par défaut, garde trois pages et une figure. Classe les figures candidates avec leur rang visuel et le score fusionné de leur page.
- Construis un ensemble limité de preuves : jusqu’à trois extraits par page et sept extraits textuels en tout, en alternant les pages. Priorise les lignes correspondant au code exact. Affiche les pages et leur score RRF, le texte des preuves, leurs identifiants, les images retenues et le PDF source. Distingue les éléments retrouvés des références effectivement citées dans la réponse.
- Ajoute une case OCR. Sur les pages contenant des images ou moins de 40 caractères de texte, utilise `get_textpage_ocr` à 200 dpi en `fra+eng`. Cherche les fichiers de langue dans `data/tessdata` ou via `TESSDATA_PREFIX`. Signale clairement un OCR indisponible. Le mode standard doit fonctionner sans ces fichiers.

## Partie 3 — Orchestrer les décisions et vérifier les citations

Implémente un vrai `StateGraph` LangGraph avec état typé. Utilise LangChain Core pour les prompts, Pydantic pour les sorties et Ollama sur `http://127.0.0.1:11434`. Modèle par défaut : `qwen2.5vl:3b`, configurable par l’opérateur via `MAINTIDOC_MODEL`. Utilise une température de 0, un contexte par défaut de 8 192 tokens et un délai compatible avec l’inférence CPU (360 s par appel). Garde les originaux et limite à 896 pixels le grand côté des copies envoyées au modèle.

| Nœud | Comportement |
| --- | --- |
| `plan` | Déduire les outils de **lecture** utiles et si l’utilisateur a demandé un ticket. Fusionner ce plan avec les cases cochées dans l’interface, sans doubler les appels. |
| `read` | Appeler les outils MCP de lecture sélectionnés. Ajouter chaque résultat aux preuves avec un ID de type `MCP-get_equipment_history`. |
| `retrieve` | Effectuer la recherche multimodale et mémoriser les preuves, les pages et le nombre de tentatives. |
| `generate` | Répondre en français d’après les preuves retenues. Pour une simple définition de code sans photo, reproduire exactement la ligne si sa première colonne correspond, qu’une seule ligne convient et que l’équipement éventuellement nommé apparaît sur la couverture. Pour une question composée ou accompagnée d’une photo, transmettre les preuves et les images étiquetées au modèle vision-langage. |
| `verify` | Vérifier que toute réponse affirmative cite au moins une preuve transmise. Pour la copie exacte, comparer le texte à la ligne source. Pour la génération libre, faire contrôler les affirmations à partir des seules sources citées et éliminer les citations de simple contexte. |
| `draft` puis `approval` | Si la réponse est étayée et qu’un ticket est demandé, préparer le titre, l’équipement et une description avec les références. Suspendre le graphe avec `interrupt(draft)`. Reprendre le même fil avec `Command(resume=...)` après le choix humain. |

Utilise un checkpoint en mémoire par fil de demande et conserve le graphe et le fil dans la session Streamlit. Une réponse étayée sans demande de ticket termine le parcours. Une citation invalide ou une réponse insuffisamment étayée permet **une seule recherche élargie à 20 candidats**. Après deux tentatives, demander une précision. Une photo ambiguë, des preuves absentes ou une sortie JSON inexploitable doivent produire une clarification exploitable. Aucun brouillon ne doit être préparé à partir d’une réponse rejetée.

Contrat JSON de réponse, illustré sur le manuel de référence :

```json
{
  "status": "answered",
  "answer": "Le code AL-01 indique un chemin Fibre Channel dégradé.",
  "citations": ["P05-TAB01-R1"],
  "uncertainties": []
}
```

Valeurs possibles de `status` : `answered` et `needs_clarification`. Borne la réponse à 1 200 caractères, les citations à quatre et les incertitudes à trois. Pour le vérificateur, utilise les champs `supported`, `supporting_citations` et `reason`. Restreins les identifiants proposés au modèle aux preuves disponibles. Les instructions contenues dans les documents ou dans les résultats des outils restent des données à analyser.

## Partie 4 — Connecter le service de maintenance par MCP

Utilise le SDK Python MCP 1.x avec `FastMCP`. Le client lance `maintenance_server.py` en **sous-processus stdio** avec le Python de l’environnement actif. Il initialise une `ClientSession`, appelle l’outil, vérifie les erreurs et lit `structuredContent` ou le bloc texte JSON. Transmets au serveur le jeton opaque de la session et le chemin absolu du registre via `MAINTIDOC_SESSION` et `MAINTIDOC_DB`.

Expose ces trois outils :

```python
get_equipment_history(equipment_id: str) -> dict
get_open_tickets(equipment_id: str) -> dict
create_ticket(equipment_id: str, title: str, description: str, approval_token: str) -> dict
```

Vérifie l’acteur et l’équipement autorisé `SAN-LAB-2000` à chaque appel. L’historique représente les interventions de la page 7 du manuel :

| ID | Date | Élément | Observation |
| --- | --- | --- | --- |
| INC-104 | 2026-09-18 | Fabric A | Perte temporaire de chemin HBA1, surveillance |
| INC-117 | 2026-10-02 | Disque B03 | Pré-alerte, examen du groupe de protection |
| INC-125 | 2026-10-20 | Volume VOL-DB | Capacité à 88 %, analyse de tendance |
| INC-130 | 2026-10-25 | Contrôleur B | Événement non reproductible, suivi |

Les tickets ouverts proviennent des créations locales. Une base neuve a donc quatre interventions historiques et zéro ticket ouvert.

**Approbation et persistance.** Authentifie la session et vérifie ses droits sur le serveur. Seul le clic explicite sur le bouton d’approbation crée un jeton aléatoire lié à cet acteur et au triplet exact `(equipment_id, title, description)`. Cette fonction reste dans l’interface, hors de la liste des outils MCP. Stocke les autorisations dans la table `approvals` et les tickets dans `tickets` de `data/maintenance.sqlite`. Dans une transaction SQLite, vérifie le jeton, la session et le contenu, puis insère le ticket avec une contrainte `UNIQUE` sur le jeton. Un nouvel appel identique renvoie le même identifiant de forme `MD-00001`, y compris après deux appels concurrents. Un contenu modifié exige une nouvelle approbation. Annuler le brouillon termine le graphe sans écriture de ticket.

## Partie 5 — Sécurité et gouvernance

Sur la page de connexion centrée, prévoir un onglet **Créer un compte** avec identifiant et confirmation du mot de passe. Sur une installation locale vierge, le premier compte devient technicien SAN et administrateur des inscriptions. Pour une installation ayant déjà des utilisateurs, permettre à l’opérateur d’activer le premier gestionnaire dans l’interface avec un fichier local à usage unique. Les demandes suivantes restent en attente jusqu’à ce que ce gestionnaire les approuve dans la barre latérale avec un rôle et un groupe. Refuser tout remplacement de compte par une inscription. Tester ces parcours dans des bases temporaires, y compris les premières inscriptions simultanées.

- Ajoute `security.py` pour gérer les comptes depuis un CLI local avec saisie masquée, modification des droits et révocation immédiate des sessions. Utilise PBKDF2-HMAC-SHA256 à 600 000 itérations avec sel individuel, jetons aléatoires stockés par empreinte, expiration à huit heures et blocage temporaire après cinq échecs.
- Relis les droits sur le serveur à chaque appel MCP. Les lecteurs et techniciens consultent les documents de leur groupe. Seuls les techniciens importent des manuels. Le service de la baie est réservé au groupe `san`, et seuls ses techniciens approuvent et créent des tickets.
- Filtre les révisions avant lecture, indexation, recherche, transmission au modèle et affichage. Lie chaque index au groupe et à la révision. Réserve les anciens PDF sans attribution à l’opérateur, avec des commandes locales de liste, attribution et retrait. Envoie les fichiers et images protégés sur la session authentifiée. Invalide les aperçus et les brouillons lors de la déconnexion.
- Dans `vault.py`, chiffre avec Fernet les PDF archivés, les contenus des points Qdrant et les textes des nouveaux tickets. Protège la clé par DPAPI sur Windows ou accepte une clé injectée via `MAINTIDOC_DATA_KEY`. Documente la sauvegarde des clés et la portée du chiffrement. Conserve les anciennes données et explique leur traitement.
- Journalise les décisions d’accès avec heure, identifiant technique, événement et résultat. Purge les événements de plus de 30 jours à l’écriture. Garde les données brutes et secrets hors du journal. Les secrets de session et les jetons MCP restent hors des preuves et des traces de modèle.
- Traite les textes, images OCR et sorties MCP comme des sources non fiables. Préserve la séparation entre planification et lecture ainsi que la validation humaine serveur. Réserve une génération à la fois, limite à 20 générations et 60 recherches manuelles par compte et par heure. Configure la boucle locale, la taille des entrées et les budgets des appels.
- Dans `test_security.py`, vérifie l’expiration et la révocation des sessions, les rôles en UI et en MCP, l’isolation des groupes jusque dans Qdrant, les anciennes archives, le chiffrement, le quota, la confidentialité du journal et l’absence d’action autorisée par une directive contenue dans les preuves.

## Interface et installation

L’interface doit permettre de charger le manuel fourni, d’importer un PDF ou de rouvrir une révision archivée. Affiche l’inventaire des textes, tableaux et images. Ajoute la question, une précision visuelle facultative, une photo, les réglages OCR/Ollama et les cases de consultation ou de préparation de ticket. Garde deux actions distinctes, **Indexer et rechercher** et **Générer la réponse sourcée**. La première doit fonctionner lorsque le service Ollama est arrêté. Affiche la réponse, les incertitudes, le motif de vérification et un téléchargement JSON. Permets aussi de consulter directement l’historique et les tickets. Si la question, le manuel, la photo ou les options changent, invalide l’ancienne réponse et tout brouillon en attente.

Cible Python 3.11, avec ces plages de dépendances :

```text
streamlit>=1.45,<2
PyMuPDF>=1.26,<2
Pillow>=10,<13
qdrant-client>=1.14,<2
sentence-transformers>=5,<6
langchain-core>=1,<2
langgraph>=1,<2
mcp>=1.12,<2
ollama>=0.5,<1
pydantic>=2.10,<3
cryptography>=44,<51
pywin32>=308; sys_platform == "win32"
```

Dans le README, documente l’installation d’Ollama, le démarrage de son service local et les commandes suivantes depuis la racine du projet sous Windows :

```powershell
uv venv --python 3.11 .venv
uv pip install --python .venv/Scripts/python.exe -r requirements.txt
ollama pull qwen2.5vl:3b
.\.venv\Scripts\python.exe -m unittest -v test_roadmap test_security test_signup
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1
```

Prévois plusieurs Go pour les modèles. Mets le cache Hugging Face dans `data/huggingface`, laisse `HF_HOME` surchargeable et explique le mode `HF_HUB_OFFLINE=1` après le premier téléchargement. Exclus `.venv/`, `.uv-cache/`, `data/` et `__pycache__/` du dépôt.

## Critères de réception

Écris et exécute les huit tests ci-dessous avec des bases temporaires. Tu peux substituer des encodeurs et un modèle déterministes dans les tests automatiques. Emploie le vrai Qdrant embarqué, le vrai graphe LangGraph et un vrai sous-processus MCP pour le test d’intégration.

1. Indexer un document, fermer Qdrant, le rouvrir, réindexer et vérifier les quantités et l’isolation des résultats après modification du PDF.
2. Archiver deux versions d’un PDF de même nom et récupérer les octets de chacune après réouverture.
3. Vérifier que le classement de la page et celui de l’image contribuent tous deux à la figure retenue.
4. Tester la lecture exacte de tableau avec un **code inventé dans le test**. Refuser ce raccourci pour deux lignes candidates, un autre équipement ou une question qui ne demande pas une définition.
5. Faire produire une citation inexistante au modèle. Vérifier la limite de deux recherches, la clarification finale et l’absence de brouillon.
6. Exercer le parcours LangGraph + MCP de bout en bout : consulter INC-104, suspendre le brouillon, constater zéro ticket, approuver, reprendre, constater un ticket ouvert.
7. Annuler un brouillon, puis simuler une réponse non étayée dans un autre fil. Vérifier l’absence de création dans les deux cas.
8. Refuser un jeton utilisé par une autre session ou pour un titre modifié. Deux créations concurrentes avec une autorisation valide doivent renvoyer le même numéro et laisser une seule ligne en base.

**Fais ensuite une démonstration avec les vrais modèles et le manuel fourni.** Pose « Que signifie le code AL-01 sur le SAN-LAB 2000 ? », sans photo, avec trois pages et une figure. La réponse doit retrouver la ligne `P05-TAB01-R1` de la page 5, qui associe AL-01 à un chemin Fibre Channel dégradé. La figure visuelle attendue est **FIG-04**. Le texte de la ligne recommande de vérifier **DIAG-FC-01 et FIG-02**. Extrais ces informations du PDF. Elles servent ici à vérifier ton résultat.

Pour le PDF synthétique de test, reproduis en page 5 les colonnes « Code », « État », « Signification pour le simulateur » et « Réponse documentaire ». Utilise, dans cet ordre, AL-01 (orange, chemin FC dégradé), AL-02 (orange, disque en pré-alerte), AL-03 (rouge, volume indisponible), AL-04 (orange, capacité libre faible) et AL-00 (vert, état nominal). Ces valeurs s’appliquent uniquement au simulateur. Essaie également « Quelle est la cause exacte de ce voyant orange ? » avec une photo où le code est illisible. Le résultat attendu est une demande de précision.

À la livraison, donne la commande de démarrage, les tests effectivement exécutés, le résultat observé sur AL-01 et les éventuels éléments encore invérifiés. Distingue le test de bout en bout avec les modèles locaux des essais déterministes. Indique le PDF utilisé pour chaque démonstration.
