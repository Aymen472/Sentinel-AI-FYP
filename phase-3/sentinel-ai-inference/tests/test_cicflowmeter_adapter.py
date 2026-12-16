import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cicflowmeter_adapter import ALL_RULES, adapt, adapt_record  # noqa: E402

ROW = {"Total Fwd Packets": 4, "Total Backward Packets": 3, "Total Length of Fwd Packets": 207,
       "Total Length of Bwd Packets": 134, "Subflow Fwd Packets": 0, "Subflow Bwd Packets": 0,
       "Subflow Fwd Bytes": 0, "Subflow Bwd Bytes": 0, "ACK Flag Count": 7, "SYN Flag Count": 2, "FIN Flag Count": 0}


def test_subflow_copies_totals():
    out = adapt(pd.DataFrame([ROW]), ("subflow",)).iloc[0]
    assert (out["Subflow Fwd Packets"], out["Subflow Bwd Packets"]) == (4, 3)
    assert (out["Subflow Fwd Bytes"], out["Subflow Bwd Bytes"]) == (207, 134)
    assert out["ACK Flag Count"] == 7  # flags untouched by this rule


def test_flags01_caps_counts():
    out = adapt(pd.DataFrame([ROW]), ("flags01",)).iloc[0]
    assert (out["ACK Flag Count"], out["SYN Flag Count"], out["FIN Flag Count"]) == (1, 1, 0)
    assert out["Subflow Fwd Packets"] == 0


def test_input_not_modified_and_record_api():
    df = pd.DataFrame([ROW])
    adapt(df, ALL_RULES)
    assert df.iloc[0]["Subflow Fwd Packets"] == 0
    assert adapt_record(ROW, ("subflow",))["Subflow Fwd Bytes"] == 207


def test_no_rules_is_identity_and_unknown_rule_rejected():
    df = pd.DataFrame([ROW])
    assert adapt(df, ()).equals(df)
    try:
        adapt(df, ("bogus",))
        raise AssertionError("unknown rule accepted")
    except ValueError:
        pass


if __name__ == "__main__":  # no pytest in the project venvs: plain runner
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("PASS", name)
