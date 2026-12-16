"""Dump the matched (training-row, Java-row) pairs of the full Friday parity run for adapter study.
Reuses java_cicflowmeter_parity_v2 matching unchanged. Writes adapter_pairs_friday.pkl (gitignored-size data, local only).
Usage: python adapter_dump_pairs.py <merged java csv>
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
java_csv = sys.argv[1]
sys.argv = [sys.argv[0], java_csv, str(HERE / "_unused.json")]
import pandas as pd  # noqa: E402
import java_cicflowmeter_parity_v2 as p2  # noqa: E402

ref, java = p2.load_ref(), p2.load_java()
ref["Label"] = ref["Label"].astype(str) + "|" + ref["_min"].astype(str)  # carry the start minute through match()
R, J, lab, how = p2.match(ref, java)
lab = pd.Series(lab).str.split("|", n=1, expand=True)
out = {"R": R, "J": J, "label": lab[0].to_numpy(), "minute": pd.to_datetime(lab[1]).to_numpy(), "how": how}
pd.to_pickle(out, HERE / "adapter_pairs_friday.pkl")
print(len(R), how, pd.Series(out["label"]).value_counts().to_dict())
