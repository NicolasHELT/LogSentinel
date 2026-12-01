"""Base de données : enregistre les visites et les alertes dans SQLite."""

import sqlite3

import config


def creer_tables():
    """Crée les 2 tables si elles n'existent pas."""
    connexion = sqlite3.connect(config.BASE)
    connexion.execute("PRAGMA journal_mode=WAL")
    connexion.execute(
        "CREATE TABLE IF NOT EXISTS requetes "
        "(timestamp INTEGER, ip TEXT, methode TEXT, page TEXT, code INTEGER, duree_ms INTEGER)"
    )
    connexion.execute(
        "CREATE TABLE IF NOT EXISTS alertes (timestamp INTEGER, ip TEXT, regle TEXT, details TEXT)"
    )
    connexion.commit()
    connexion.close()


def enregistrer_requete(requete):
    """Sauve une visite."""
    connexion = sqlite3.connect(config.BASE)
    connexion.execute(
        "INSERT INTO requetes VALUES (?, ?, ?, ?, ?, ?)",
        (requete["timestamp"], requete["ip"], requete["methode"],
         requete["page"], requete["code"], requete["duree_ms"]),
    )
    connexion.commit()
    connexion.close()


def enregistrer_alerte(timestamp, ip, regle, details):
    """Sauve une alerte."""
    connexion = sqlite3.connect(config.BASE)
    connexion.execute("INSERT INTO alertes VALUES (?, ?, ?, ?)", (timestamp, ip, regle, details))
    connexion.commit()
    connexion.close()
