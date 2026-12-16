"""Build the CERT r4.2 user-day table exactly as defined in protocol.json (features + labels + split).

Reads the extracted CSVs as data (chunked), writes userdays.pkl and build_summary.json in this folder.
Usage: python build_userdays.py <extracted r4.2 dir> <answers dir>
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Dict, List

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
PROTO = json.loads((HERE / "protocol.json").read_text(encoding="utf-8"))
KW = PROTO["features"]["keyword_lists_fixed_now"]
FMT = "%m/%d/%Y %H:%M:%S"
CHUNK = 2_000_000


def off_hours(ts: pd.Series) -> pd.Series:
    h = ts.dt.hour
    return ((h < 7) | (h > 20) | (ts.dt.dayofweek >= 5)).astype(int)


def has_header(path: Path, first: str) -> bool:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.readline().lower().startswith(first)


def read_chunks(path: Path, names: List[str], usecols: List[str]):
    hdr = has_header(path, "id,")
    return pd.read_csv(path, names=names, header=0 if hdr else None, usecols=usecols, chunksize=CHUNK,
                       dtype=str, on_bad_lines="skip", engine="c")


def agg_add(acc: List[pd.DataFrame], df: pd.DataFrame) -> None:
    acc.append(df)


def finish(acc: List[pd.DataFrame]) -> pd.DataFrame:
    return pd.concat(acc).groupby(["user", "day"]).sum() if acc else pd.DataFrame()


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def main(data_dir: Path, answers_dir: Path) -> None:
    t0 = time.time()
    # ---------------------------------------------------------------- logon (full file, needed for sessions)
    lg = pd.read_csv(data_dir / "logon.csv", dtype=str)
    lg["ts"] = pd.to_datetime(lg["date"], format=FMT)
    lg["day"] = lg["ts"].dt.normalize()
    lg = lg.sort_values(["user", "pc", "ts"])
    on = lg[lg["activity"] == "Logon"].copy()
    on["off"] = off_hours(on["ts"])
    # session durations: Logon followed by the next Logoff on the same user+pc
    lg["next_act"] = lg.groupby(["user", "pc"])["activity"].shift(-1)
    lg["next_ts"] = lg.groupby(["user", "pc"])["ts"].shift(-1)
    ses = lg[(lg["activity"] == "Logon") & (lg["next_act"] == "Logoff")].copy()
    ses["dur"] = ((ses["next_ts"] - ses["ts"]).dt.total_seconds() / 60).clip(0, 1440)
    train_mask = on["ts"] < pd.Timestamp(PROTO["split"]["train"].split("< ")[1])
    home_pc = on[train_mask].groupby("user")["pc"].agg(lambda s: s.mode().iloc[0])
    on["other_pc"] = (on["pc"] != on["user"].map(home_pc)).astype(int)
    ud = on.groupby(["user", "day"]).agg(logons=("id", "size"), after_hours_logons=("off", "sum"),
                                         logons_on_other_pcs=("other_pc", "sum"),
                                         first_ts=("ts", "min"))
    ud["login_hour"] = ud["first_ts"].dt.hour
    ud = ud.drop(columns="first_ts")
    ud = ud.join(ses.groupby(["user", "day"])["dur"].sum().clip(upper=1440).rename("session_duration_min"), how="left")
    pcs: Dict[str, pd.DataFrame] = {"logon": lg[["user", "day", "pc"]]}
    log(f"logon done: {len(lg):,} rows")

    # ---------------------------------------------------------------- device
    dv = pd.read_csv(data_dir / "device.csv", dtype=str)
    dv["ts"] = pd.to_datetime(dv["date"], format=FMT)
    dv["day"] = dv["ts"].dt.normalize()
    dv = dv[dv["activity"] == "Connect"]
    dv["off"] = off_hours(dv["ts"])
    ud = ud.join(dv.groupby(["user", "day"]).agg(usb_connects=("id", "size"), after_hours_usb_connects=("off", "sum")),
                 how="outer")
    pcs["device"] = dv[["user", "day", "pc"]]
    log(f"device done: {len(dv):,} connects")

    # ---------------------------------------------------------------- file
    acc, pcl = [], []
    for ch in read_chunks(data_dir / "file.csv", ["id", "date", "user", "pc", "filename", "content"],
                          ["date", "user", "pc", "filename"]):
        ts = pd.to_datetime(ch["date"], format=FMT)
        d = pd.DataFrame({"user": ch["user"], "day": ts.dt.normalize(), "file_copies": 1,
                          "after_hours_file_copies": off_hours(ts),
                          "exe_or_zip_file_copies": ch["filename"].str.lower().str.endswith((".exe", ".zip")).astype(int)})
        acc.append(d)
        pcl.append(pd.DataFrame({"user": ch["user"], "day": ts.dt.normalize(), "pc": ch["pc"]}))
    ud = ud.join(finish(acc), how="outer")
    pcs["file"] = pd.concat(pcl)
    log("file done")

    # ---------------------------------------------------------------- email
    acc, pcl = [], []
    for ch in read_chunks(data_dir / "email.csv",
                          ["id", "date", "user", "pc", "to", "cc", "bcc", "from", "size", "attachments", "content"],
                          ["date", "user", "pc", "to", "cc", "bcc", "size", "attachments"]):
        ts = pd.to_datetime(ch["date"], format=FMT)
        rcpt = (ch["to"].fillna("") + ";" + ch["cc"].fillna("") + ";" + ch["bcc"].fillna("")).str.lower()
        ext = rcpt.str.split(";").apply(lambda xs: any(x and not x.endswith("@dtaa.com") for x in xs)).astype(int)
        d = pd.DataFrame({"user": ch["user"], "day": ts.dt.normalize(), "emails_sent": 1,
                          "emails_to_external_domain": ext,
                          "email_attachments": pd.to_numeric(ch["attachments"], errors="coerce").fillna(0),
                          "data_volume_mb": pd.to_numeric(ch["size"], errors="coerce").fillna(0) / 1e6,
                          "after_hours_emails": off_hours(ts)})
        acc.append(d)
        pcl.append(pd.DataFrame({"user": ch["user"], "day": ts.dt.normalize(), "pc": ch["pc"]}))
    ud = ud.join(finish(acc), how="outer")
    pcs["email"] = pd.concat(pcl).drop_duplicates()
    log("email done")

    # ---------------------------------------------------------------- http (14.5 GB, chunked)
    acc, pcl = [], []
    job = "|".join(KW["job_sites"])
    leak = "|".join(k.replace(".", r"\.") for k in KW["cloud_or_leak_sites"])
    n = 0
    for ch in read_chunks(data_dir / "http.csv", ["id", "date", "user", "pc", "url", "content"],
                          ["date", "user", "pc", "url"]):
        ts = pd.to_datetime(ch["date"], format=FMT)
        url = ch["url"].fillna("").str.lower()
        d = pd.DataFrame({"user": ch["user"], "day": ts.dt.normalize(), "http_visits": 1,
                          "http_visits_job_sites": url.str.contains(job).astype(int),
                          "http_visits_cloud_storage_or_leak_sites": url.str.contains(leak).astype(int),
                          "after_hours_http": off_hours(ts)})
        acc.append(d.groupby(["user", "day"]).sum())
        pcl.append(pd.DataFrame({"user": ch["user"], "day": ts.dt.normalize(), "pc": ch["pc"]}).drop_duplicates())
        n += len(ch)
        log(f"http {n:,} rows")
    ud = ud.join(pd.concat(acc).groupby(level=[0, 1]).sum(), how="outer")
    pcs["http"] = pd.concat(pcl).drop_duplicates()

    # ---------------------------------------------------------------- distinct PCs, contract features
    allpc = pd.concat(pcs.values()).drop_duplicates()
    ud = ud.join(allpc.groupby(["user", "day"])["pc"].nunique().rename("distinct_systems_accessed"), how="left")
    ud = ud.fillna(0).reset_index()
    ud["is_weekend"] = (ud["day"].dt.dayofweek >= 5).astype(int)
    act_off = ud[["after_hours_logons", "after_hours_usb_connects", "after_hours_file_copies",
                  "after_hours_emails", "after_hours_http"]].sum(axis=1)
    ud["off_hours_flag"] = ((act_off > 0) | (ud["is_weekend"] == 1)).astype(int)
    ud["files_downloaded"] = ud["file_copies"]
    ud["unique_ips"] = ud["distinct_systems_accessed"]  # approximation documented in the protocol
    ud["failed_logins"] = 0.0                          # not available in r4.2 (imputed)
    ud["db_queries"] = 0.0                             # not available in r4.2 (imputed)
    ud.loc[ud["logons"] == 0, "login_hour"] = np.nan    # no logon that day

    # ---------------------------------------------------------------- role (LDAP, first month a user appears)
    roles = []
    for f in sorted((data_dir / "LDAP").glob("*.csv")):
        l = pd.read_csv(f, dtype=str)
        roles.append(l[["user_id", "role"]])
    role = pd.concat(roles).drop_duplicates("user_id").set_index("user_id")["role"]
    ud["role"] = ud["user"].map(role).fillna("unknown")

    # ---------------------------------------------------------------- labels + split
    ins = pd.read_csv(next(answers_dir.rglob("insiders.csv")), dtype=str)
    ins = ins[ins["dataset"] == "4.2"]
    mal = set()
    scen = {}
    for _, r in ins.iterrows():
        scen[r["user"]] = int(r["scenario"])
        f = next(answers_dir.rglob(r["details"]))
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(",", 4)
            if len(parts) >= 4:
                mal.add((parts[3], pd.Timestamp(pd.to_datetime(parts[2], format=FMT).normalize())))
    ud["malicious"] = [int((u, d) in mal) for u, d in zip(ud["user"], ud["day"])]
    ud["scenario"] = ud["user"].map(scen).fillna(0).astype(int)
    tr = pd.Timestamp(PROTO["split"]["train"].split("< ")[1])
    te = pd.Timestamp(PROTO["split"]["test"].split(">= ")[1])
    ud["split"] = np.where(ud["day"] < tr, "train", np.where(ud["day"] < te, "validation", "test"))
    ud.to_pickle(HERE / "userdays.pkl")
    summary = {
        "user_days": int(len(ud)), "users": int(ud["user"].nunique()),
        "days": [str(ud["day"].min().date()), str(ud["day"].max().date())],
        "malicious_user_days": int(ud["malicious"].sum()),
        "malicious_events_matched_days": len(mal),
        "by_split": {s: {"user_days": int((ud["split"] == s).sum()), "malicious": int(ud.loc[ud["split"] == s, "malicious"].sum()),
                         "insiders": int(ud.loc[(ud["split"] == s) & (ud["malicious"] == 1), "user"].nunique())}
                     for s in ("train", "validation", "test")},
        "insiders_by_scenario_with_malicious_days_in_test": {
            str(k): int(ud.loc[(ud["split"] == "test") & (ud["malicious"] == 1) & (ud["scenario"] == k), "user"].nunique())
            for k in (1, 2, 3)},
        "seconds": round(time.time() - t0, 1),
    }
    (HERE / "build_summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
