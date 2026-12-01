# LogSentinel (version simple)

Mini SIEM en Python : un générateur écrit de faux logs web, un agent les collecte,
un collecteur les récupère en TCP, détecte les attaques bruteforce et enregistre tout
dans SQLite. Grafana affiche le résultat.

## Architecture

![Schéma](docs/schema.png)

```
Générateur --(fichier access.log)--> Agent <--(TCP, PULL)--> Collecteur --(sqlite3)--> Base SQLite <-- Grafana
```

| Composant | Fichier | Fonctions |
|---|---|---|
| Générateur | `generateur.py` | `creer_ligne()`, `creer_attaque()`, `ecrire_ligne()` |
| Agent | `agent.py` | `lire_nouvelles_lignes()`, `stocker_lignes()`, `envoyer_lignes()` |
| Collecteur | `collecteur.py` | `demander_lignes()`, `decouper_ligne()`, `detecter_bruteforce()` |
| Base de données | `base.py` | `creer_tables()`, `enregistrer_requete()`, `enregistrer_alerte()` |
| Affichage | Grafana | lit la base toutes les 5 s |

Réglages (fichier, port, seuils) : `config.json`.

### Format d'une ligne de log

```
1764147000 192.168.1.5 GET /produits 200 52
heure(s)   IP          méthode page  code durée(ms)
```

### Échange TCP (mode PULL)

1. Le collecteur se connecte à l'agent (127.0.0.1:5000) et envoie `DEMANDE`.
2. L'agent répond avec toutes les lignes en mémoire, puis vide sa mémoire.
3. Le collecteur recommence toutes les 5 secondes.

TCP plutôt qu'UDP : la connexion est fiable, aucune ligne de log n'est perdue.

### Base SQLite (`logsentinel.db`)

| Table | Colonnes |
|---|---|
| `requetes` | id, timestamp, ip, methode, page, code, duree_ms |
| `alertes` | id, timestamp, ip, regle, details |

Mode WAL (Grafana lit pendant que Python écrit), index sur `timestamp`, requêtes paramétrées `?`.

### Règle de détection

**Bruteforce** : plus de 15 `POST /login` depuis la même IP en moins de 30 secondes.

## Installation

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Lancement (3 terminaux, dans cet ordre)

```powershell
python agent.py
python collecteur.py
python generateur.py            # ou : python generateur.py attaque
```

Arrêt : `Ctrl+C` dans chaque terminal.

## Grafana

1. Installer le plugin `frser-sqlite-datasource`, puis redémarrer Grafana.
2. *Connections > Data sources > Add* : **SQLite**, Path = chemin complet de `logsentinel.db`.
3. *Dashboards > New > Import* : `grafana/dashboard.json`.

Panneaux : requêtes par seconde par code HTTP, temps de réponse moyen, pages les plus visitées
(filtre `$methode`), nombre d'alertes, journal des alertes. Rafraîchissement 5 s.

## Tests

```powershell
pytest -q
ruff check .
```

## Limites

- Une seule règle de détection (bruteforce).
- L'agent relit tout le fichier à chaque fois (simple mais pas optimisé).
- Une connexion SQLite par enregistrement (simple mais lent si beaucoup de trafic).
- Pas de purge automatique des anciennes données.
