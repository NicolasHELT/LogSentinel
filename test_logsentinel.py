"""Tests simples (lancer avec : pytest)."""

import collecteur


def test_decouper_ligne():
    requete = collecteur.decouper_ligne("1764147000 192.168.1.5 GET /produits 200 52")
    assert requete["ip"] == "192.168.1.5"
    assert requete["code"] == 200


def test_bruteforce():
    requete = {"ip": "10.0.0.66", "page": "/login"}
    resultat = False
    for i in range(16):
        resultat = collecteur.detecter_bruteforce(requete)
    assert resultat is True
