"""Collecteur : demande les lignes à l'agent, les analyse et les enregistre."""

import logging
import socket
import time

import base
import config

logging.basicConfig(level=logging.INFO)

compteur = {}     # nombre de logins ratés par IP


def demander_lignes():
    """Envoie une demande à l'agent et récupère les lignes."""
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)        # SOCK_DGRAM = UDP
    client.sendto("DEMANDE".encode(), (config.IP_AGENT, config.PORT_AGENT))
    message, adresse = client.recvfrom(65000)                     # on attend la réponse
    client.close()
    texte = message.decode()
    if texte == "":
        return []
    return texte.split("\n")


def decouper_ligne(ligne):
    """Coupe la ligne en morceaux et les range dans un dictionnaire."""
    morceaux = ligne.split(" ")
    return {
        "timestamp": int(morceaux[0]),
        "ip": morceaux[1],
        "methode": morceaux[2],
        "page": morceaux[3],
        "code": int(morceaux[4]),
        "duree_ms": int(morceaux[5]),
    }


def detecter_bruteforce(requete):
    """Renvoie True si une IP a raté trop de connexions."""
    if requete["page"] != "/login":
        return False
    ip = requete["ip"]
    compteur[ip] = compteur.get(ip, 0) + 1
    if compteur[ip] > config.SEUIL_BRUTEFORCE:
        compteur[ip] = 0
        return True
    return False


if __name__ == "__main__":
    base.creer_tables()
    logging.info("Collecteur démarré")
    while True:
        lignes = demander_lignes()
        for ligne in lignes:
            requete = decouper_ligne(ligne)
            base.enregistrer_requete(requete)
            if detecter_bruteforce(requete):
                base.enregistrer_alerte(requete["timestamp"], requete["ip"], "bruteforce", "trop de logins")
                logging.warning("ALERTE bruteforce depuis %s", requete["ip"])
        logging.info("%d lignes reçues", len(lignes))
        time.sleep(config.PAUSE)
