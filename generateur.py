"""Générateur : écrit de fausses visites dans access.log."""

import logging
import random
import time

import config

logging.basicConfig(level=logging.INFO)

PAGES = ["/", "/produits", "/panier", "/contact"]
CODES = [200, 200, 200, 404, 500]


def creer_ligne():
    """Fabrique une visite normale."""
    heure = int(time.time())
    ip = "192.168.1." + str(random.randint(1, 50))
    page = random.choice(PAGES)
    code = random.choice(CODES)
    duree = random.randint(10, 300)
    return f"{heure} {ip} GET {page} {code} {duree}"


def creer_attaque():
    """Fabrique une tentative de connexion ratée (toujours la même IP)."""
    heure = int(time.time())
    return f"{heure} 10.0.0.66 POST /login 401 50"


def ecrire_ligne(ligne):
    """Ajoute la ligne à la fin du fichier."""
    with open(config.FICHIER_LOG, "a") as fichier:
        fichier.write(ligne + "\n")


reponse = input("Lancer une attaque ? (o/n) : ")
logging.info("Générateur démarré, Ctrl+C pour arrêter")
while True:
    ecrire_ligne(creer_ligne())
    if reponse == "o":
        ecrire_ligne(creer_attaque())
    time.sleep(0.5)
