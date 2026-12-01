"""Agent : lit access.log, garde les lignes et les envoie au collecteur (UDP) quand il demande."""

import logging
import socket

import config

logging.basicConfig(level=logging.INFO)

memoire = []      # les lignes en attente d'envoi


def lire_nouvelles_lignes(deja_lues):
    """Renvoie les lignes du fichier qu'on n'a pas encore lues."""
    with open(config.FICHIER_LOG) as fichier:
        toutes = fichier.readlines()
    return toutes[deja_lues:]


def stocker_lignes(lignes):
    """Ajoute les lignes dans la mémoire."""
    for ligne in lignes:
        memoire.append(ligne.strip())


def envoyer_lignes(adresse_collecteur):
    """Envoie la mémoire au collecteur, puis la vide."""
    texte = "\n".join(memoire)
    serveur.sendto(texte.encode(), adresse_collecteur)
    logging.info("%d lignes envoyées", len(memoire))
    memoire.clear()


deja_lues = 0
serveur = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)   # SOCK_DGRAM = UDP
serveur.bind((config.IP_AGENT, config.PORT_AGENT))           # on écoute sur ce port
logging.info("Agent prêt, en attente du collecteur")
while True:
    message, adresse_collecteur = serveur.recvfrom(1024)      # on attend une demande
    nouvelles = lire_nouvelles_lignes(deja_lues)
    deja_lues = deja_lues + len(nouvelles)
    stocker_lignes(nouvelles)
    envoyer_lignes(adresse_collecteur)
