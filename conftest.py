"""Permet à pytest de trouver les fichiers du projet."""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
os.chdir(os.path.dirname(__file__))
