"""Deterministic adapter: official Java CICFlowMeter (today's source, commit 98a5eba) features -> CICIDS2017 CSV contract.

Each rule is a DEFINITIONAL difference between the 2017 extractor that produced the training CSV and today's source.
Rules were derived on the Friday Bot pairs (12:34-15:59 UTC) and the CSE-CIC-IDS2018 v3 study only; Friday PortScan,
DDoS and afternoon benign traffic are held out for evaluation (parity/adapter_eval.py).

  subflow   : training CSV has Subflow Fwd/Bwd Packets/Bytes == the flow totals on 100% of Bot pairs; today's source
              emits ~0 (its subflow logic changed). -> copy the totals.
  flags01   : training (and the official 2018 CSVs) hold TCP flag features as 0/1; today's source counts flags
              (ACK up to thousands). -> cap every *Flag Count* at 1.

Rules are opt-in by name so each can be evaluated alone. Pure function: input DataFrame is not modified.
"""
from __future__ import annotations

import pandas as pd

FLAG_COUNTS = ["FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
               "URG Flag Count", "CWE Flag Count", "ECE Flag Count"]
SUBFLOW = {"Subflow Fwd Packets": "Total Fwd Packets", "Subflow Bwd Packets": "Total Backward Packets",
           "Subflow Fwd Bytes": "Total Length of Fwd Packets", "Subflow Bwd Bytes": "Total Length of Bwd Packets"}
ALL_RULES = ("subflow", "flags01")


def adapt(df: pd.DataFrame, rules=ALL_RULES) -> pd.DataFrame:
    unknown = set(rules) - set(ALL_RULES)
    if unknown:
        raise ValueError(f"unknown adapter rules: {sorted(unknown)}")
    out = df.copy()
    if "subflow" in rules:
        for dst, src in SUBFLOW.items():
            if src in out.columns:
                out[dst] = out[src]
    if "flags01" in rules:
        for c in FLAG_COUNTS:
            if c in out.columns:
                out[c] = (pd.to_numeric(out[c], errors="coerce").fillna(0) > 0).astype(float)
    return out


def adapt_record(rec: dict, rules=ALL_RULES) -> dict:
    """Single-flow version for a live path (dict of CICIDS feature name -> value)."""
    return adapt(pd.DataFrame([rec]), rules).iloc[0].to_dict()
