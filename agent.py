"""Agent : lit access.log, garde les lignes en mémoire et les envoie au collecteur (TCP).

Mode PULL : l'agent attend. C'est le collecteur qui se connecte et demande les lignes.

Lancement :
    python agent.py
"""

import json
import logging
import socket

with open("config.json", encoding="utf-8") as f:
    CONFIG = json.load(f)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# Liste des lignes en attente d'envoi (la "mémoire" de l'agent)
memoire = []
# Nombre de lignes du fichier déjà lues
deja_lues = 0


def lire_nouvelles_lignes() -> list:
    """Lit les lignes ajoutées au fichier depuis la dernière lecture.

    Returns:
        La liste des nouvelles lignes (vide s'il n'y en a pas).
    """
    global deja_lues                             # on modifie la variable définie plus haut
    try:
        with open(CONFIG["fichier_log"], encoding="utf-8") as fichier:
            toutes = fichier.readlines()         # on relit tout le fichier (simple, pas optimisé)
    except FileNotFoundError:
        return []                                # le fichier n'existe pas encore
    if len(toutes) < deja_lues:
        deja_lues = 0                            # fichier vidé ou remplacé : on repart du début
    nouvelles = toutes[deja_lues:]               # on garde seulement les nouvelles lignes
    deja_lues = len(toutes)                      # on retient où on en est
    return nouvelles


def stocker_lignes(lignes: list) -> None:
    """Ajoute les lignes à la mémoire de l'agent.

    Args:
        lignes: Les nouvelles lignes lues.
    """
    for ligne in lignes:
        memoire.append(ligne.strip())            # strip() enlève le retour à la ligne


def envoyer_lignes(connexion: socket.socket) -> None:
    """Envoie toutes les lignes en mémoire au collecteur, puis vide la mémoire.

    Args:
        connexion: La connexion TCP ouverte par le collecteur.
    """
    texte = "\n".join(memoire)                   # on colle les lignes avec un retour à la ligne
    connexion.sendall(texte.encode("utf-8"))     # on envoie le texte en octets
    logging.info("%d lignes envoyées au collecteur", len(memoire))
    memoire.clear()                              # la mémoire est vidée après l'envoi


def main() -> None:
    """Boucle : lire le fichier, stocker, et répondre au collecteur quand il demande."""
    # Création du serveur TCP
    serveur = socket.socket(socket.AF_INET, socket.SOCK_STREAM)   # SOCK_STREAM = TCP
    serveur.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # relance possible tout de suite
    serveur.bind((CONFIG["agent_ip"], CONFIG["agent_port"]))       # adresse et port d'écoute
    serveur.listen()                                               # on attend des connexions
    serveur.settimeout(1)          # accept() n'attend qu'une seconde, puis on relit le fichier
    logging.info("Agent en écoute sur le port %d", CONFIG["agent_port"])
    try:
        while True:
            # 1. Lire les nouvelles lignes du fichier et les garder en mémoire
            stocker_lignes(lire_nouvelles_lignes())
            # 2. Le collecteur demande-t-il les lignes ?
            try:
                connexion, adresse = serveur.accept()
            except TimeoutError:
                continue                         # personne n'a demandé : on recommence
            demande = connexion.recv(1024).decode("utf-8")
            if demande == "DEMANDE":
                envoyer_lignes(connexion)
            connexion.close()
    except KeyboardInterrupt:
        logging.info("Agent arrêté")
    finally:
        serveur.close()


if __name__ == "__main__":
    main()
