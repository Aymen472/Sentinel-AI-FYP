"""Leakage-free CERT r4.2 user-day features (v4).

CERT's generator gives every user an exactly constant daily number of web visits / logons and an almost constant number
of e-mails and first-logon hour. Any exact count of those, or any deviation from it, marks injected events instead of
behaviour. v4 therefore never uses a total count, duration, volume, clock hour or account-age value. It keeps only
"did this kind of thing happen" flags, web-category shares, and the two counts with natural day-to-day noise (USB, file copies).
All history statistics use earlier days of the same user only; nothing is fitted on other users or later days.
"""
import numpy as np
import pandas as pd

FORBIDDEN = ("http_visits", "after_hours_http", "logons", "emails_sent", "emails_to_external_domain", "email_attachments",
             "data_volume_mb", "session_duration_min", "login_hour", "distinct_systems_accessed", "history_days")
FLAGS = {"night_logon": "after_hours_logons", "night_usb": "after_hours_usb_connects", "night_web": "after_hours_http",
         "night_copy": "after_hours_file_copies", "other_pc": "logons_on_other_pcs", "usb": "usb_connects",
         "copy": "file_copies", "exe_zip_copy": "exe_or_zip_file_copies"}
SHARES = {"job_share": "http_visits_job_sites", "leak_share": "http_visits_cloud_storage_or_leak_sites"}
COUNTS = {"usb_n": "usb_connects", "copy_n": "file_copies"}


def build(ud: pd.DataFrame):
    ud = ud.sort_values(["user", "day"]).reset_index(drop=True)
    u = ud["user"]
    f = pd.DataFrame({k: (ud[c] > 0).astype("float32") for k, c in FLAGS.items()})
    s = pd.DataFrame({k: (ud[c] / ud["http_visits"].clip(lower=1)).astype("float32") for k, c in SHARES.items()})
    n = pd.DataFrame({k: ud[c].astype("float32") for k, c in COUNTS.items()})
    X = pd.concat([f, s, n], axis=1)
    base = X.copy()
    prev = base.groupby(u, sort=False).shift(1)

    def roll(frame, w, how, minp=1):
        r = getattr(frame.groupby(u, sort=False).rolling(w, min_periods=minp), how)()
        return r.reset_index(level=0, drop=True).sort_index()

    m7, m28, m60 = roll(base, 7, "mean"), roll(base, 28, "mean"), roll(prev, 60, "mean", 5)
    s60 = roll(prev[list(SHARES) + list(COUNTS)], 60, "std", 5)
    for c in FLAGS:
        X[f"{c}_rate7"], X[f"{c}_rate28"], X[f"{c}_rate60prev"] = m7[c], m28[c], m60[c]
        X[f"{c}_new"] = ((base[c] == 1) & (m60[c] == 0)).astype("float32")
    for c in list(SHARES) + list(COUNTS):
        X[f"{c}_m7"], X[f"{c}_m28"] = m7[c], m28[c]
        X[f"{c}_z"] = ((base[c] - m60[c]) / s60[c].clip(lower=0.02 if c in SHARES else 0.5)).clip(-10, 20)
        X[f"{c}_wk_delta"] = m7[c] - m60[c]
    assert not set(FORBIDDEN) & set(X.columns)
    return ud, X.astype("float32")
