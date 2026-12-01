"""Générateur : crée un faux trafic web et l'écrit dans access.log.

Lancement :
    python generateur.py            -> trafic normal
    python generateur.py attaque    -> trafic normal + attaque bruteforce
"""

import json
import logging
import random
import sys
import time

# On lit les réglages dans config.json
with open("config.json", encoding="utf-8") as f:
    CONFIG = json.load(f)

# Le journal s'affiche dans la console avec l'heure
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# Pages possibles du faux site
PAGES = ["/", "/produits", "/panier", "/contact", "/login"]
# Codes HTTP possibles (200 = OK, 404 = introuvable, 500 = erreur serveur)
CODES = [200, 200, 200, 200, 200, 404, 500]


def creer_ligne() -> str:
    """Fabrique une visite normale.

    Returns:
        Une ligne au format : timestamp ip methode page code duree_ms
    """
    timestamp = int(time.time())                    # heure actuelle en secondes
    ip = "192.168.1." + str(random.randint(1, 50))  # une IP au hasard
    page = random.choice(PAGES)                     # une page au hasard
    code = random.choice(CODES)                     # un code au hasard
    duree = random.randint(10, 300)                 # durée en millisecondes
    return f"{timestamp} {ip} GET {page} {code} {duree}"


def creer_attaque() -> str:
    """Fabrique une tentative de connexion ratée (attaque bruteforce).

    Returns:
        Une ligne POST /login avec le code 401 (mot de passe refusé), toujours depuis la même IP.
    """
    timestamp = int(time.time())
    return f"{timestamp} 10.0.0.66 POST /login 401 50"


def ecrire_ligne(ligne: str) -> None:
    """Ajoute une ligne à la fin du fichier access.log.

    Args:
        ligne: La ligne à écrire.
    """
    # "a" = append : on ajoute à la fin sans effacer le fichier
    with open(CONFIG["fichier_log"], "a", encoding="utf-8") as fichier:
        fichier.write(ligne + "\n")


def main() -> None:
    """Écrit des lignes en boucle jusqu'à Ctrl+C."""
    # Si on a tapé "python generateur.py attaque", on active l'attaque
    attaque = len(sys.argv) > 1 and sys.argv[1] == "attaque"
    logging.info("Générateur démarré (attaque : %s)", attaque)
    try:
        while True:
            ecrire_ligne(creer_ligne())          # une visite normale
            if attaque:
                ecrire_ligne(creer_attaque())    # une tentative de login en plus
            time.sleep(0.5)                      # pause d'une demi-seconde
    except KeyboardInterrupt:
        logging.info("Générateur arrêté")


if __name__ == "__main__":
    main()
