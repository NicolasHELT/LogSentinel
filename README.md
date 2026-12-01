# LogSentinel (version simple)

Un générateur écrit de fausses visites web dans `access.log`. Un agent lit ce fichier
et garde les lignes. Toutes les 5 secondes, le collecteur les demande à l'agent en UDP,
détecte les attaques bruteforce et enregistre tout dans SQLite. Grafana affiche le résultat.

![Schéma](docs/schema.png)

```
Générateur --(access.log)--> Agent <--(UDP)--> Collecteur --> Base SQLite <-- Grafana
```

## Fichiers

| Fichier | Rôle | Fonctions |
|---|---|---|
| `config.py` | Réglages (fichier, port, seuil) | aucune |
| `generateur.py` | Écrit de fausses visites | `creer_ligne()`, `creer_attaque()`, `ecrire_ligne()` |
| `agent.py` | Lit le fichier, garde les lignes, les envoie | `lire_nouvelles_lignes()`, `stocker_lignes()`, `envoyer_lignes()` |
| `collecteur.py` | Demande les lignes, les analyse | `demander_lignes()`, `decouper_ligne()`, `detecter_bruteforce()` |
| `base.py` | Enregistre dans SQLite | `creer_tables()`, `enregistrer_requete()`, `enregistrer_alerte()` |
| `grafana/dashboard.json` | Tableau de bord Grafana | |
| `test_logsentinel.py` | Tests | |

Une ligne de log : `1764147000 192.168.1.5 GET /produits 200 52`
(heure en secondes, IP, méthode, page, code HTTP, durée en ms).

Règle : une IP qui rate plus de 15 connexions sur `/login` déclenche une alerte `bruteforce`.

Base `logsentinel.db` : table `requetes` (timestamp, ip, methode, page, code, duree_ms)
et table `alertes` (timestamp, ip, regle, details).

## Installation

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Lancement (3 terminaux, dans cet ordre)

```powershell
python generateur.py     # répondre o pour lancer une attaque, n sinon
python agent.py
python collecteur.py
```

Arrêt : `Ctrl+C` dans chaque terminal.

## Grafana

1. Plugin `frser-sqlite-datasource` installé.
2. Source de données SQLite : Path = chemin complet de `logsentinel.db`.
3. Import de `grafana/dashboard.json`.

## Tests

```powershell
pytest
ruff check .
```

## Limites

- Une seule règle (bruteforce), sans fenêtre de temps.
- L'agent relit tout le fichier à chaque demande.
- Pas de purge des anciennes données.

## Pourquoi UDP

Plus simple : pas de connexion à ouvrir ni à fermer, on envoie un message (`sendto`) et on
reçoit la réponse (`recvfrom`). Limites : UDP ne garantit pas la livraison (acceptable ici,
tout est sur la même machine) et un message est limité à environ 64 Ko.
