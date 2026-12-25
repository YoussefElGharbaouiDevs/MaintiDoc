# Fiche de limites et risques

**Usage prévu.** Démonstration pédagogique : reconnaître un message suspect, connaître les premiers gestes, consulter une vulnérabilité, préparer un ticket. Un analyste garde la décision.

**Usages exclus.** Décision automatique, action sur un système, preuve juridique, remplacement d’une équipe de réponse, données réelles d’une entreprise.

## Ce que l’assistant peut manquer

| Limite | Conséquence |
| --- | --- |
| Modèle distant, en version d’évaluation chez Groq | Il peut être retiré ou limité ; sans réseau, ou si les quotas de Groq et de Gemini sont tous deux atteints, plus de réponse. Catégorie ou impact parfois mal estimé |
| Vérification faite par le même modèle | Une affirmation mal soutenue peut passer ; ouvrir la source avant une action importante |
| Guides surtout en anglais, écrits pour des équipes informatiques | Conseils parfois trop techniques pour un employé |
| Gemini en relais | Le modèle peut changer d’une demande à l’autre, et même au cours d’une demande : style et jugement varient. Ses poids sont fermés, alors que le sujet demande un modèle ouvert |
| Analyse statique | Un site piégé récent ou une pièce jointe au nom banal ne présente aucun indice |
| SPF, DKIM et DMARC lus dans l’en-tête | Un message transmis hors de son serveur d’origine peut contenir un en-tête falsifié |
| Capture d’écran | Texte lu par le modèle, sans en-têtes ni vraie destination des liens ; une image peut être truquée. Elle peut éveiller un soupçon, jamais rassurer |
| Question dictée | Un mot mal reconnu change le sens : relire le texte avant l’envoi. Accents, bruit et arabe non mesurés |
| Copies locales datées | Une faille ou une adresse signalée après la copie est inconnue |
| Inventaire et historique fictifs | Aucun lien avec un parc réel |

« Aucun indice connu » ne signifie jamais « sûr ».

## Risques et mesures

| Risque | Mesure | À surveiller |
| --- | --- | --- |
| Consigne cachée dans un e-mail, une image ou un document | Contenu traité comme une donnée, outils choisis par des règles, aucune action offerte au modèle | Le texte de la réponse peut être influencé |
| Ticket créé sans accord | Jeton lié à la session et au contenu exact, contrôlé par le serveur MCP | Analyste qui approuve sans lire |
| Fuite entre groupes | Droits relus à chaque appel, filtre avant la recherche | Mauvais groupe attribué |
| Donnée personnelle dans une demande | Chiffrement, suppression à 30 jours, masquage dans les tickets | Noms et formats non reconnus |
| Demande envoyée à Google (Gemini, offre gratuite) | Avertissement avant l’envoi, même masquage, service facultatif (`CYBERSEC_PROVIDERS=groq` l’écarte) | Réutilisation et relecture humaine par Google : données fictives seulement |
| Demande envoyée à Groq | Masquage des secrets et numéros reconnus, avertissement avant l’envoi, données fictives seulement | Noms, captures et formats non reconnus partent en clair |
| Enregistrement vocal envoyé à Groq ou à Google | Avertissement, enregistrement jamais conservé par l’application, texte relu avant l’analyse | Rien n’y est masqué : un mot de passe prononcé part en clair |
| Réponse lue à voix haute | Bouton d’arrêt, lecture automatique réglable | Personnes à proximité |
| Passage par Meta avec WhatsApp | Avertissement, liaison par code, pas d’approbation par ce canal | Conservation par Meta |
| Perte de la clé | Sauvegarde décrite dans le README | Données irrécupérables |

## État des mesures

Premier essai avec le modèle le 2026-12-24, presque entièrement avec Gemini : 134 scénarios, 126 réussis selon les contrôles automatiques, 105 selon un décompte plus strict (langue de la réponse, demandes de précision inutiles). Second essai le 2026-12-25 après corrections, uniquement avec Gemini : 126 sur 135 selon les mêmes règles, et 120 après lecture des réponses par un modèle d’IA, car 6 réponses passent les contrôles sans être utiles (images illisibles ou anodines, résultat d’un outil mal restitué). Les corrections ont été conçues sur ces mêmes scénarios : le progrès est sans doute surestimé. Qwen, le modèle principal, n’est pas mesuré séparément, et aucune personne n’a noté les réponses. Le reranker rr1 gagne 0,031 nDCG@5, avec un intervalle à 95 % qui contient zéro. Ses questions ont été écrites et relues par un modèle d’IA, et les 150 scénarios n’ont pas encore été relus par une personne. Aucun de ces résultats ne doit être présenté comme une validation humaine.
