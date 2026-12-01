"""Collecteur : demande les lignes à l'agent (TCP), les analyse et les enregistre en base.

Lancement (l'agent doit déjà tourner) :
    python collecteur.py
"""

import json
import logging
import socket
import time

import base

with open("config.json", encoding="utf-8") as f:
    CONFIG = json.load(f)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# Pour chaque IP, la liste des heures de ses POST /login récents
tentatives = {}


def demander_lignes() -> list:
    """Se connecte à l'agent en TCP, demande les lignes et les reçoit.

    Returns:
        La liste des lignes reçues (vide si l'agent n'a rien ou ne répond pas).
    """
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)    # TCP
    try:
        client.connect((CONFIG["agent_ip"], CONFIG["agent_port"]))
    except ConnectionRefusedError:
        logging.warning("Agent injoignable, nouvel essai plus tard")
        client.close()
        return []
    client.sendall("DEMANDE".encode("utf-8"))    # on envoie la demande
    texte = ""
    while True:                                  # on reçoit jusqu'à ce que l'agent ferme
        morceau = client.recv(4096)
        if not morceau:
            break
        texte = texte + morceau.decode("utf-8")
    client.close()
    if texte == "":
        return []
    return texte.split("\n")                     # une ligne par élément


def decouper_ligne(ligne: str) -> dict:
    """Sépare une ligne en morceaux : heure, IP, méthode, page, code, durée.

    Args:
        ligne: Exemple "1764147000 192.168.1.5 GET /produits 200 52"

    Returns:
        Un dictionnaire avec les morceaux, ou None si la ligne est invalide.
    """
    morceaux = ligne.split(" ")                  # on coupe à chaque espace
    if len(morceaux) != 6:
        return None                              # ligne mal formée : on l'ignore
    return {
        "timestamp": int(morceaux[0]),
        "ip": morceaux[1],
        "methode": morceaux[2],
        "page": morceaux[3],
        "code": int(morceaux[4]),
        "duree_ms": int(morceaux[5]),
    }


def detecter_bruteforce(requete: dict) -> bool:
    """Vérifie si une IP fait trop de tentatives de connexion.

    Règle : plus de 15 POST sur /login depuis la même IP en moins de 30 secondes.

    Args:
        requete: Dictionnaire produit par decouper_ligne().

    Returns:
        True si c'est une attaque bruteforce, sinon False.
    """
    if requete["methode"] != "POST" or requete["page"] != "/login":
        return False                             # pas une tentative de connexion
    ip = requete["ip"]
    if ip not in tentatives:
        tentatives[ip] = []                      # première tentative de cette IP
    tentatives[ip].append(requete["timestamp"])
    # On ne garde que les tentatives des 30 dernières secondes
    limite = requete["timestamp"] - CONFIG["fenetre_bruteforce"]
    recentes = []
    for heure in tentatives[ip]:
        if heure > limite:
            recentes.append(heure)
    tentatives[ip] = recentes
    if len(recentes) > CONFIG["seuil_bruteforce"]:
        tentatives[ip] = []                      # on remet à zéro après l'alerte
        return True
    return False


def main() -> None:
    """Toutes les 5 secondes : demander, découper, détecter, enregistrer."""
    base.creer_tables()
    logging.info("Collecteur démarré")
    try:
        while True:
            lignes = demander_lignes()
            for ligne in lignes:
                requete = decouper_ligne(ligne)
                if requete is None:
                    continue                     # ligne invalide : on passe à la suivante
                base.enregistrer_requete(requete)
                if detecter_bruteforce(requete):
                    details = "Plus de 15 POST /login en 30 s"
                    base.enregistrer_alerte(requete["timestamp"], requete["ip"], "bruteforce", details)
                    logging.warning("ALERTE bruteforce depuis %s", requete["ip"])
            logging.info("%d lignes traitées", len(lignes))
            time.sleep(CONFIG["pause_collecteur"])
    except KeyboardInterrupt:
        logging.info("Collecteur arrêté")


if __name__ == "__main__":
    main()
