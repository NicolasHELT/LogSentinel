"""Base de données : enregistre les visites et les alertes dans SQLite (logsentinel.db)."""

import json
import sqlite3

with open("config.json", encoding="utf-8") as f:
    CONFIG = json.load(f)


def creer_tables() -> None:
    """Crée les tables au démarrage si elles n'existent pas encore."""
    connexion = sqlite3.connect(CONFIG["base"])
    # Mode WAL : Grafana peut lire pendant que Python écrit
    connexion.execute("PRAGMA journal_mode=WAL")
    connexion.execute(
        "CREATE TABLE IF NOT EXISTS requetes ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " timestamp INTEGER, ip TEXT, methode TEXT, page TEXT, code INTEGER, duree_ms INTEGER)"
    )
    connexion.execute(
        "CREATE TABLE IF NOT EXISTS alertes ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " timestamp INTEGER, ip TEXT, regle TEXT, details TEXT)"
    )
    # Index sur timestamp : Grafana filtre toujours sur la période affichée
    connexion.execute("CREATE INDEX IF NOT EXISTS idx_req_ts ON requetes(timestamp)")
    connexion.execute("CREATE INDEX IF NOT EXISTS idx_alerte_ts ON alertes(timestamp)")
    connexion.commit()                           # on valide les changements
    connexion.close()                            # on ferme la base


def enregistrer_requete(requete: dict) -> None:
    """Sauve une visite dans la table requetes.

    Args:
        requete: Dictionnaire produit par decouper_ligne() du collecteur.
    """
    connexion = sqlite3.connect(CONFIG["base"])
    # Les ? sont remplacés par les valeurs : protège contre l'injection SQL
    connexion.execute(
        "INSERT INTO requetes (timestamp, ip, methode, page, code, duree_ms)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (requete["timestamp"], requete["ip"], requete["methode"],
         requete["page"], requete["code"], requete["duree_ms"]),
    )
    connexion.commit()
    connexion.close()


def enregistrer_alerte(timestamp: int, ip: str, regle: str, details: str) -> None:
    """Sauve une alerte dans la table alertes.

    Args:
        timestamp: Heure de l'alerte (secondes).
        ip: IP de l'attaquant.
        regle: Nom de la règle déclenchée (ex : bruteforce).
        details: Explication lisible.
    """
    connexion = sqlite3.connect(CONFIG["base"])
    connexion.execute(
        "INSERT INTO alertes (timestamp, ip, regle, details) VALUES (?, ?, ?, ?)",
        (timestamp, ip, regle, details),
    )
    connexion.commit()
    connexion.close()
