"""Import helpers: each phase is a separate source tree, so load modules by file path."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MITRE_COPIES = {
    "phase3": ROOT / "phase-3" / "sentinel-ai-inference" / "mitre_attack.py",
    "phase4": ROOT / "phase-4" / "src" / "mitre_attack.py",
    "phase6": ROOT / "phase-6" / "src" / "mitre_attack.py",
}


def load(name: str, path: Path, add_dir_to_path: bool = False):
    if add_dir_to_path and str(path.parent) not in sys.path:
        sys.path.insert(0, str(path.parent))
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def aggregator():
    # aggregator does `from mitre_attack import ...`, so its own folder must be importable.
    return load("sentinel_p6_aggregator", ROOT / "phase-6" / "src" / "aggregator.py", add_dir_to_path=True)


def compliance_engine():
    return load("sentinel_p5_compliance_engine", ROOT / "phase-5" / "src" / "compliance_engine.py")
