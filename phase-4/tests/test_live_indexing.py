"""The live path reads every event of the hour and never loses an alert on a re-run (bug of 2026-12-19).

No Elasticsearch and no model: requests.post is replaced by a small fake. Plain runner: python this_file.py"""

import copy
import json
import sys
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import run_elk_pipeline as P  # noqa: E402

ARGS = (("u", "p"), Path("ca.pem"))


class FakeES:
    def __init__(self, events=(), docs=None):
        self.events, self.docs, self.seq, self.race = list(events), docs or {}, {}, False

    def post(self, url, json=None, data=None, **kw):
        if url.endswith("/_search"):
            r = json["query"]["bool"]["filter"][0]["range"]["@timestamp"]
            hit = [e for e in self.events if e["_source"]["@timestamp"] >= r["gte"]
                   and ("lt" not in r or e["_source"]["@timestamp"] < r["lt"]) and ("lte" not in r or e["_source"]["@timestamp"] <= r["lte"])]
            hit.sort(key=lambda e: e["_source"]["@timestamp"], reverse=True)
            return self.reply({"hits": {"hits": hit[: json["size"]]}})
        if url.endswith("/_mget"):
            out = self.reply({"docs": [{"_id": i, "found": i in self.docs, "_seq_no": self.seq.get(i, 0), "_primary_term": 1,
                                        "_source": copy.deepcopy(self.docs.get(i))} for i in json["ids"]]})
            if self.race:  # another run writes between the read and the write
                self.seq = {i: 99 for i in self.docs}
            return out
        lines, items = [loads(x) for x in data.decode().splitlines()], []
        for head, doc in zip(lines[::2], lines[1::2]):
            (op, m), = head.items()
            i = m["_id"]
            ok = i not in self.docs if op == "create" else m["if_seq_no"] == self.seq.get(i, 0)
            if ok:
                self.docs[i], self.seq[i] = doc, self.seq.get(i, 0) + 1
            items.append({op: {"status": 200 if ok else 409}})
        return self.reply({"errors": any(v["status"] == 409 for i in items for v in i.values()), "items": items, "took": 1})

    @staticmethod
    def reply(body):
        return NS(status_code=200, json=lambda: body, raise_for_status=lambda: None)


loads = json.loads


def ev(i, ms):
    return {"_index": "w", "_id": str(i), "_source": {"@timestamp": f"2026-12-19T07:00:00.{ms:03d}Z"}}


def doc(risk, alert, n=1):
    return {"event": {"ingested": f"run{n}"}, "sentinel": {"risk_score": risk, "severity": "high" if alert else "none", "alert": alert}}


def run(es, d, i="u-07"):
    with mock.patch.object(P.requests, "post", es.post):
        return P.index_live_docs("https://es", "ix", [d], [i], *ARGS)


def test_events_beyond_one_page_are_read_once_each():
    events = [ev(i, i // 2) for i in range(25)]  # pairs share a millisecond, so page borders cut through pairs
    with mock.patch.object(P, "PAGE", 4), mock.patch.object(P.requests, "post", FakeES(events).post):
        hits, complete = P.fetch_all_events("https://es", [], "2026-12-19T07:00:00", "2026-12-19T08:00:00", *ARGS)
    assert complete and sorted(int(h["_id"]) for h in hits) == list(range(25))
    stamps = [h["_source"]["@timestamp"] for h in hits]
    assert stamps == sorted(stamps, reverse=True)


def test_more_than_a_page_in_one_millisecond_is_reported_as_incomplete():
    with mock.patch.object(P, "PAGE", 4), mock.patch.object(P.requests, "post", FakeES([ev(i, 1) for i in range(9)]).post):
        hits, complete = P.fetch_all_events("https://es", [], "2026-12-19T07:00:00", "2026-12-19T08:00:00", *ARGS)
    assert not complete and len(hits) == 4


def test_lower_rescore_keeps_the_alert_and_is_noted():
    es = FakeES()
    run(es, doc(85.07, True, 1))
    r = run(es, doc(15.07, False, 2))
    d = es.docs["u-07"]
    assert (d["sentinel"]["risk_score"], d["sentinel"]["alert"], d["event"]["ingested"]) == (85.07, True, "run1")
    assert d["sentinel"]["last_rescore"]["risk_score"] == 15.07 and r["alerts_kept"] == 1
    run(es, doc(60.0, True, 3))  # still an alert, but lower
    assert es.docs["u-07"]["sentinel"]["risk_score"] == 85.07


def test_higher_or_first_alert_replaces_the_earlier_result():
    es = FakeES()
    for risk, alert in ((15.0, False), (10.0, False), (60.0, True), (90.0, True)):
        assert run(es, doc(risk, alert))["alerts_kept"] == 0
        assert es.docs["u-07"]["sentinel"]["risk_score"] == risk


def test_hours_do_not_affect_each_other():
    es = FakeES()
    run(es, doc(85.0, True))
    run(es, doc(5.0, False), "u-08")
    assert es.docs["u-07"]["sentinel"]["alert"] and not es.docs["u-08"]["sentinel"]["alert"]


def test_a_write_from_another_run_is_not_overwritten():
    es = FakeES(docs={"u-07": doc(50.0, True)})
    es.race = True
    r = run(es, doc(90.0, True))
    assert r["errors"] and r["indexed"] == 0 and es.docs["u-07"]["sentinel"]["risk_score"] == 50.0


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
