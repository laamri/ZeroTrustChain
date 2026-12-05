import sys
from pathlib import Path

# Permet `python -m pytest libs/ztc_chain/tests` depuis la racine sans installer le paquet.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
