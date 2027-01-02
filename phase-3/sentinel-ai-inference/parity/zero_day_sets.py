"""Flow sets for the 25 Dec 2026 zero-day study (beacon detector, v11u). One place for paths, labels and the
time split of the owner's own benign captures, so the detector threshold, v11u training and the final table all use
exactly the same rows.

Every set is a Java CICFlowMeter (98a5eba) flow CSV. Per flow: `attack` (bool), `benign` (bool; flows that are
neither, e.g. CICIDS "DROP" rows with no labelled twin, are left out of the counts) and `half`:
  "train"  first half (by start time) of the owner's benign flows: may be used for training and thresholds
  "test"   second half: held out, only for the false-alarm numbers
  ""       not one of the owner's captures
Split point = median start time of the capture's benign flows.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ML = ROOT / "phase-2" / "sentinel-ai-ml"
CICIDS_JAVA = ML / "data" / "cicids2017_java"
LAB21 = Path("D:/lab_20261221/scored/lab_eth.pcap_Flow.csv")
LAB21_TIMELINE = ROOT / "phase-4" / "research" / "lab_test_20261221" / "timeline.json"
HOME23 = Path("D:/live_20261223/scored/live_eth.pcap_Flow.csv")
CSE18_FLOWS = HERE / "java_cfm_out_cse2018_bot"
CSE18_C2 = "18.219.211.138"  # Bot (Ares/Zeus) controller, CSE-CIC-IDS2018 Friday-02-03-2018 (dataset documentation)
CSE18_VICTIMS = ["172.31.69.23", "172.31.69.17", "172.31.69.14", "172.31.69.12", "172.31.69.10", "172.31.69.8",
                 "172.31.69.6", "172.31.69.26", "172.31.69.29", "172.31.69.30"]
CTU13_FLOWS = HERE / "java_cfm_out_ctu13_r2"
# R2 pre-registered final test (ZERO_DAY_ROUNDS.md): infected and reliable normal hosts per scenario README
CTU13 = {"s05": {"file": "capture20110815-2.truncated.pcap_Flow.csv", "infected": ["147.32.84.165"]},
         "s07": {"file": "capture20110816-2.truncated.pcap_Flow.csv", "infected": ["147.32.84.165"]},
         "s11": {"file": "capture20110818-2.truncated.pcap_Flow.csv",
                 "infected": ["147.32.84.165", "147.32.84.191", "147.32.84.192"]}}
CTU13_NORMAL = ["147.32.84.170", "147.32.84.134", "147.32.84.164"]
# R2b pre-registered final test (ZERO_DAY_ROUNDS.md): full pcaps; key -> (labelled host, "attack" | "benign")
R2B_FLOWS = HERE / "java_cfm_out_ctu13_r2b"
R2B = {"bot_s01_neris": ("147.32.84.165", "attack"), "bot_s06_donbot": ("147.32.84.165", "attack"),
       "bot_s08_qvod": ("147.32.84.165", "attack"), "normal_20": ("10.0.2.15", "benign"),
       "normal_24": ("10.0.2.15", "benign"), "normal_26": ("10.0.2.15", "benign")}
# R3 pre-registered final test (ZERO_DAY_ROUNDS.md R3)
R3_FLOWS = HERE / "java_cfm_out_ctu13_r3"
R3 = {"bot_s02_neris": ("147.32.84.165", "attack"), "bot_s03_rbot": ("147.32.84.165", "attack"),
      "bot_s12_nsis": ("147.32.84.165,147.32.84.191,147.32.84.192", "attack"),
      "bot_s13_virut": ("147.32.84.165", "attack"), "normal_23": ("10.0.2.15", "benign"),
      "normal_28": ("10.0.2.15", "benign")}
# R4 pre-registered final test (ZERO_DAY_ROUNDS.md R4): Stratosphere 2017-2018 malware + CTU-Normal
R4_FLOWS = HERE / "java_cfm_out_ctu_r4"
R4 = {"mal_303_sathurbot": ("192.168.1.112", "attack"), "mal_306_artemis": ("192.168.1.115", "attack"),
      "mal_313_ursnif": ("192.168.1.122", "attack"), "mal_320_ccleaner": ("192.168.1.112", "attack"),
      "mal_322_dridex": ("192.168.1.116", "attack"), "mal_323_trickster": ("192.168.1.127", "attack"),
      "normal_25": ("10.0.2.15", "benign"), "normal_27": ("10.0.2.15", "benign"), "normal_29": ("10.0.2.15", "benign")}
# R5 pre-registered final test (ZERO_DAY_ROUNDS.md R5): Stratosphere 2018 malware + CTU-Normal-7/21/33
R5_FLOWS = HERE / "java_cfm_out_ctu_r5"
R5 = {"mal_339_webcompanion": ("192.168.1.119", "attack"), "mal_345_cobalt": ("192.168.1.121", "attack"),
      "mal_347_bitcoinminer": ("192.168.1.126", "attack"), "mal_349_adload": ("192.168.1.122", "attack"),
      "mal_350_mansabo": ("192.168.1.126", "attack"), "mal_351_xmrig": ("192.168.1.121", "attack"),
      "normal_07": ("10.0.0.46", "benign"), "normal_21": ("192.168.1.191", "benign"),
      "normal_33": ("10.0.2.15", "benign")}
# R6 pre-registered final test (ZERO_DAY_ROUNDS.md R6). None = the README names no host: the labelled host is the
# busiest private host with flows to public addresses, written by zero_day_r6_supervisor.py to ctu_r6_hosts.json and
# committed before any R6 scoring.
R6_FLOWS = HERE / "java_cfm_out_ctu_r6"
R6_README = {"mal_352_coinstealer": ("192.168.1.129", "attack"), "mal_353_simda": (None, "attack"),
             "mal_364_htbot": ("192.168.1.130", "attack"), "mal_371_dynamer": ("192.168.1.120", "attack"),
             "mal_409_hancitor": ("192.168.1.114", "attack"), "normal_14": (None, "benign"),
             "normal_18": (None, "benign"), "normal_30": (None, "benign")}
R6_HOSTS_FILE = HERE / "ctu_r6_hosts.json"


def _r6():
    if not R6_HOSTS_FILE.exists():
        return None
    j = json.loads(R6_HOSTS_FILE.read_text(encoding="utf-8"))
    return {k: (h or j[k], kind) for k, (h, kind) in R6_README.items()}


R6 = _r6()
CTU_SPECS = {"ctu_r2b": (R2B, R2B_FLOWS), "ctu_r3": (R3, R3_FLOWS), "ctu_r4": (R4, R4_FLOWS), "ctu_r5": (R5, R5_FLOWS)}
if R6 is not None:
    CTU_SPECS["ctu_r6"] = (R6, R6_FLOWS)
PCAP_DIRS = {"ctu_r2b": "ctu13_r2b", "ctu_r3": "ctu13_r3", "ctu_r4": "ctu_r4", "ctu_r5": "ctu_r5", "ctu_r6": "ctu_r6"}
# R8 pre-registered final test (ZERO_DAY_ROUNDS.md R8): every README names its host
R8_FLOWS = HERE / "java_cfm_out_ctu_r8"
R8 = {"mal_262_sennoma": ("192.168.1.126", "attack"), "mal_264_emotet": ("192.168.1.113", "attack"),
      "mal_270_wannacry": ("192.168.1.119", "attack"), "mal_274_razy": ("192.168.1.123", "attack"),
      "normal_22": ("192.168.1.191", "benign"), "normal_32": ("10.0.2.15", "benign")}
CTU_SPECS["ctu_r8"] = (R8, R8_FLOWS)
PCAP_DIRS["ctu_r8"] = "ctu_r8"
# R11 pre-registered final test (ZERO_DAY_R11_PREREG.md): every README names its host
R11_FLOWS = HERE / "java_cfm_out_ctu_r11"
R11 = {"mal_217_bikf": ("192.168.1.118", "attack"), "mal_219_kovter": ("192.168.1.119", "attack"),
       "mal_224_zbot": ("192.168.1.121", "attack"),
       # 231-1 CoreBot dropped: host check failed, no eligible replacement (ZERO_DAY_R12_PREREG.md, 2 Jan 2027)
       "mal_232_taobao": ("192.168.1.128", "attack"),
       "normal_12": ("10.0.0.46", "benign"), "normal_31": ("10.0.2.15", "benign")}
CTU_SPECS["ctu_r11"] = (R11, R11_FLOWS)
PCAP_DIRS["ctu_r11"] = "ctu_r11"
# R13 pre-registered final test (ZERO_DAY_R13_PREREG.md, amendment A): Stratosphere README hosts + CSE-2018 workstations
R13_FLOWS = HERE / "java_cfm_out_ctu_r13"
R13 = {"mal_162_upatre": ("10.0.2.105", "attack"), "mal_169_miuref": ("192.168.1.113", "attack"),
       "mal_189_vawtrak": ("192.168.1.127", "attack"), "mal_198_allaple": ("192.168.1.121", "attack"),
       "mal_67_cridex": ("10.0.2.28", "attack"),
       "normal_cse_64_111": ("172.31.64.111", "benign"), "normal_cse_64_115": ("172.31.64.115", "benign")}
CTU_SPECS["ctu_r13"] = (R13, R13_FLOWS)
PCAP_DIRS["ctu_r13"] = "ctu_r13"
# R14 pre-registered final test (ZERO_DAY_R14_PREREG.md): the R13 set + two IoT-23 benign captures
R14_FLOWS = HERE / "java_cfm_out_ctu_r14"
# 162-2 Upatre and 189-2 Vawtrak dropped: payload share 0.010 / 0.060 < 0.5 (ZERO_DAY_R14_PREREG.md, before scoring)
R14 = {**{k: v for k, v in R13.items() if k not in ("mal_162_upatre", "mal_189_vawtrak")}, "normal_iot_echo": ("192.168.2.3", "benign"), "normal_iot_hue": ("192.168.1.132", "benign")}
CTU_SPECS["ctu_r14"] = (R14, R14_FLOWS)
PCAP_DIRS["ctu_r14"] = "ctu_r14"
A5_SHIFT_S = 299
JAVA_TS = "%d/%m/%Y %I:%M:%S %p"
USECOLS = None  # all columns (v11 scoring needs the 72 flow features)


def start_time(ts: pd.Series) -> pd.Series:
    t = pd.to_datetime(ts.astype(str), format=JAVA_TS, errors="coerce")
    if t.isna().mean() > 0.5:
        t = pd.to_datetime(ts.astype(str), format="ISO8601", errors="coerce")
    return t


def _halves(t: pd.Series, benign: np.ndarray) -> np.ndarray:
    tb = t[benign & t.notna().to_numpy()]
    cut = tb.quantile(0.5) if len(tb) else pd.NaT
    h = np.where(t.to_numpy() <= np.datetime64(cut), "train", "test") if pd.notna(cut) else np.full(len(t), "")
    return np.where(benign, h, "").astype(object)


def lab21_windows():
    tl = json.load(open(LAB21_TIMELINE, encoding="utf-8-sig"))
    ws = list(tl["windows"])
    for w in [w for w in ws if w["name"].startswith("A5")]:
        ws.append({**w, "name": w["name"] + f" (+{A5_SHIFT_S} s capture clock)",
                   "start_utc": str(pd.Timestamp(w["start_utc"]) + pd.Timedelta(seconds=A5_SHIFT_S)),
                   "end_utc": str(pd.Timestamp(w["end_utc"]) + pd.Timedelta(seconds=A5_SHIFT_S))})
    return tl["attacker_ip"], tl["victim_ip"], ws


def load(name: str, usecols=USECOLS) -> pd.DataFrame:
    """Returns the flow DataFrame (Java column names, stripped) plus _t, attack, benign, half, set."""
    if name.startswith("cicids_"):
        df = pd.read_csv(CICIDS_JAVA / f"{name[7:]}.csv", low_memory=False, usecols=usecols)
        df.columns = df.columns.str.strip()
        lab = df["Label"].astype(str).str.strip()
        attack = ~lab.isin(["BENIGN", "DROP"]).to_numpy()
        benign = (lab == "BENIGN").to_numpy()
        half = np.full(len(df), "", dtype=object)
    elif name in ("lab21", "home23"):
        df = pd.read_csv(LAB21 if name == "lab21" else HOME23, low_memory=False, usecols=usecols)
        df.columns = df.columns.str.strip()
        if name == "lab21":
            a, v, _ = lab21_windows()
            s, d = df["Src IP"].astype(str), df["Dst IP"].astype(str)
            attack = (((s == a) & (d == v)) | ((s == v) & (d == a))).to_numpy()
        else:
            attack = np.zeros(len(df), dtype=bool)
        benign = ~attack
        half = None
    elif name == "cse18":
        files = sorted(CSE18_FLOWS.glob("*_Flow.csv"))
        if not files:
            raise FileNotFoundError(CSE18_FLOWS)
        df = pd.concat([pd.read_csv(f, low_memory=False, usecols=usecols).assign(_file=f.name) for f in files],
                       ignore_index=True)
        df.columns = df.columns.str.strip()
        s, d = df["Src IP"].astype(str), df["Dst IP"].astype(str)
        attack = ((s == CSE18_C2) | (d == CSE18_C2)).to_numpy()
        benign = ~attack
        half = np.full(len(df), "", dtype=object)
    elif name == "ctu13":
        parts = []
        for key, v in CTU13.items():
            x = pd.read_csv(CTU13_FLOWS / v["file"], low_memory=False, usecols=usecols)
            x.columns = x.columns.str.strip()
            s, d = x["Src IP"].astype(str), x["Dst IP"].astype(str)
            inf = s.isin(v["infected"]) | d.isin(v["infected"])
            nor = (s.isin(CTU13_NORMAL) | d.isin(CTU13_NORMAL)) & ~inf
            parts.append(x.assign(_file=key, attack=inf.to_numpy(), benign=nor.to_numpy()))
        df = pd.concat(parts, ignore_index=True)
        attack, benign = df.pop("attack").to_numpy(), df.pop("benign").to_numpy()
        half = np.full(len(df), "", dtype=object)
    elif name in CTU_SPECS:
        parts = []
        spec, folder = CTU_SPECS[name]
        for key, (host, kind) in spec.items():
            x = pd.read_csv(folder / f"{key}.pcap_Flow.csv", low_memory=False, usecols=usecols)
            x.columns = x.columns.str.strip()
            hs = host.split(",")
            on = (x["Src IP"].astype(str).isin(hs) | x["Dst IP"].astype(str).isin(hs)).to_numpy()
            parts.append(x.assign(_file=key, attack=on & (kind == "attack"), benign=on & (kind == "benign")))
        df = pd.concat(parts, ignore_index=True)
        attack, benign = df.pop("attack").to_numpy(), df.pop("benign").to_numpy()
        half = np.full(len(df), "", dtype=object)
    else:
        raise KeyError(name)
    t = start_time(df["Timestamp"])
    if half is None:
        half = _halves(t, benign)
    return df.assign(_t=t, attack=attack, benign=benign, half=half, set=name)


CICIDS_TRAIN_DAYS = ["cicids_monday", "cicids_tuesday", "cicids_wednesday", "cicids_thursday"]
