"""Rules of research/web_mail_v1 and the table builder. Plain runner: python this_file.py"""

import importlib.util
import io
import random
import sys
import tempfile
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parents[1] / "research" / "web_mail_v1"


def load(name):
    spec = importlib.util.spec_from_file_location("wm_" + name, HERE / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


R, T, D = load("rules"), load("tables"), load("domains")


def test_new_sites_only():
    assert R.new_site_days({40: {1}, 43: {2}}, 0, 2) == [43]
    assert R.new_site_days({40: {1, 2}}, 6, 2) == [40] and R.new_site_days({40: {1, 2}}, 7, 2) == []  # 28 recorded days before the week
    assert R.new_site_days({10: {1}, 40: {1, 2}}, 0, 2) == []  # site 1 is an old habit
    assert R.new_site_days({10: {1}, 100: {1, 2}}, 0, 2) == [100]  # but not after eight weeks without it


def test_new_sites_equal_a_plain_version():
    rng = random.Random(5)
    for _ in range(30):
        s = {d: {rng.randint(0, 6) for _ in range(rng.randint(1, 2))} for d in range(200) if rng.random() < 0.15}
        want = []
        for d in sorted(s):
            week = {x for e in s for x in s[e] if d - 6 <= e <= d}
            old = {x for e in s for x in s[e] if d - 62 <= e <= d - 7}
            if d >= 34 and len(week - old) >= 2:
                want.append(d)
        assert R.new_site_days(s, 0, 2) == want


def test_both_signs_are_needed():
    usual = {d: 1 for d in range(100)}
    assert R.job_usb([], usual, 0, 60, 1.0) == []
    assert R.job_usb([80], {}, 0, 60, 1.0) == []
    assert R.job_usb([80], usual, 0, 60, 1.0) == [80]  # once per window
    assert R.job_usb([80], usual, 0, 60, 1.5) == []
    assert R.job_usb([80], {**usual, 90: 9}, 0, 60, 1.5) == [90]
    assert R.job_usb([80], {d: 1 for d in range(145, 160)}, 0, 60, 0) == []  # too long after the sign


def test_away_mail():
    assert R.away_mail([10], 2, 1) == [] and R.away_mail([10, 20, 25], 2, 1) == [20]
    assert R.away_mail([1, 31, 41, 100, 110], 2, 1) == [41]  # a habit: two such days in the 90 days before
    assert R.away(3, 20) and not R.away(3, 19) and not R.away(30, 25)


def test_domain_list():
    assert D.match("www.monster.com") == "monster.com" and D.match("de.linkedin.com.") == "linkedin.com"
    assert D.match("notmonster.com") is None and D.match("monster.com.evil.net") is None and D.match("google.com") is None


def test_tables():
    web = b"id,date,user,pc,url,content\n" + b"".join(b"{x},01/02/2010 07:00:00,U1,P1,http://%s/a/b.htm,words, more\n" % h for h in (b"www.monster.com", b"monster.com", b"private.example"))
    head = b"id,date,user,pc,to,cc,bcc,from,activity,size,attachments,content\n"
    row = lambda to, frm, act, att: b"{x},01/02/2010 07:00:00,U1,P1,%s,,,%s,%s,100,%s,w,w\n" % (to, frm, act, att)  # noqa: E731
    mail = head + row(b"a@dtaa.com", b"u@dtaa.com", b"Send", b"x(1)") + row(b"b@out.com;a@dtaa.com", b"u@dtaa.com", b"Send", b"x(1);y(2)") \
        + row(b"b@out.com", b"me@home.net", b"Send", b"") + row(b"me@home.net", b"u@dtaa.com", b"Send", b"x(1)") + row(b"b@out.com", b"u@dtaa.com", b"View", b"x(1)")
    with tempfile.TemporaryDirectory() as t:
        T.web(io.BytesIO(web), T.Names(), Path(t) / "w.npz")
        T.mail(io.BytesIO(mail), T.Names(), T.Names(), Path(t) / "m.npz")
        w, m = dict(np.load(Path(t) / "w.npz")), dict(np.load(Path(t) / "m.npz"))
    assert w["domain"].tolist() == [-1, D.LIST.index("monster.com")] and w["visits"].tolist() == [3, 2]
    assert m["attachments"].tolist() == [2, 0, 1] and m["own"].tolist() == [0, 0, 1] and m["outside"].tolist() == [1, 1, 1]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
