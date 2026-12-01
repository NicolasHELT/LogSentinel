"""Réglages du projet. On les change ici, pas dans le code."""

FICHIER_LOG = "access.log"    # fichier écrit par le générateur
BASE = "logsentinel.db"       # fichier de la base SQLite
IP_AGENT = "127.0.0.1"        # adresse de l'agent
PORT_AGENT = 5000             # port UDP de l'agent
SEUIL_BRUTEFORCE = 15         # nombre de logins ratés avant l'alerte
PAUSE = 5                     # le collecteur demande les lignes toutes les 5 secondes
