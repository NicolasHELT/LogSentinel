"""Tests simples : découpage d'une ligne, détection bruteforce, format du générateur."""

import collecteur
import generateur


def test_decouper_ligne():
    requete = collecteur.decouper_ligne("1764147000 192.168.1.5 GET /produits 200 52")
    assert requete["ip"] == "192.168.1.5"
    assert requete["page"] == "/produits"
    assert requete["code"] == 200


def test_ligne_invalide():
    assert collecteur.decouper_ligne("n'importe quoi") is None


def test_bruteforce():
    collecteur.tentatives.clear()
    alerte = False
    for i in range(16):                          # 16 tentatives en 16 secondes
        requete = {"timestamp": 1000 + i, "ip": "10.0.0.66", "methode": "POST", "page": "/login"}
        alerte = collecteur.detecter_bruteforce(requete)
    assert alerte is True


def test_pas_de_bruteforce_si_lent():
    collecteur.tentatives.clear()
    alerte = False
    for i in range(16):                          # 16 tentatives espacées de 10 s
        requete = {"timestamp": 1000 + i * 10, "ip": "10.0.0.66", "methode": "POST", "page": "/login"}
        alerte = collecteur.detecter_bruteforce(requete)
    assert alerte is False


def test_creer_ligne():
    morceaux = generateur.creer_ligne().split(" ")
    assert len(morceaux) == 6
