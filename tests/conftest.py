import sys
from pathlib import Path

# Let tests import the local `_paths` helper under pytest as well as `python -m unittest`.
sys.path.insert(0, str(Path(__file__).resolve().parent))
