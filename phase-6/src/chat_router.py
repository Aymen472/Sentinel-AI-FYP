"""Chooses the data source for an "Ask Sentinel" question when no cloud model is available (no key, no internet).

The old way counted fixed keywords and asked the small local model when none matched. That model is slow on this CPU and often
picks a wrong source. This router compares the question with labelled example questions (English and Roman Urdu):
  1. words are reduced to shared concepts ("password", "credential", "pin" -> one concept), so wording matters less;
  2. each example is a TF-IDF vector of concepts plus character 4-grams (4-grams absorb spelling variants);
  3. the score of a source is the mean similarity of its two closest examples; the best source wins if it is close enough.
It is deterministic, runs in about a millisecond and needs no extra package. Requests to change something, or to reveal a
secret, are recognised first and never reach a data source.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, List, Optional, Tuple

EXAMPLES: Dict[str, List[str]] = {
    "failed_logons": [
        "how many failed logins", "failed login attempts in the last day", "show event 4625", "wrong password attempts on this computer",
        "brute force attack on an account", "is someone guessing a password", "which user failed to sign in", "unsuccessful logon attempts",
        "galat password kitni dafa laga", "failed login kitne hue", "kis account par password guess ho raha hai", "login fail hua kya",
        "was an account locked out", "account lock kyun hua", "login attempts refused", "kisi ne login ki koshish ki", "too many wrong credentials",
    ],
    "logons": [
        "how many successful logons", "who logged in today", "show event 4624", "which users signed in to windows", "list of successful logins",
        "kis ne login kiya", "aaj kaun login hua", "when did the user last log on", "who was using the pc at night", "login history",
        "computer kis ne use kiya", "who was on the machine", "user session times", "who accessed the machine",
    ],
    "network": [
        "how many network attacks", "show ddos traffic", "any port scan detected", "is there a dos attack on the server", "network alerts this week",
        "network par attack hua", "which ip address is attacking", "top attack sources", "suspicious network flows", "botnet traffic detected",
        "live traffic or replay traffic", "are the network alerts real or test data", "benign and malicious flows", "intrusion detection results",
        "kis ip se attack aa raha hai", "strange connections from outside", "traffic kitni hai",
    ],
    "insider": [
        "any insider threat alerts", "ueba sessions and alerts", "which employee has high risk", "unusual user behaviour", "risky users",
        "insider alerts kitne hain", "kaun sa user khatarnak hai", "employee ka ajeeb behaviour", "anomalous user activity",
        "is an employee copying confidential data", "user working at unusual hours", "staff misuse of access", "data theft by staff",
        "top risky user", "kis bande ka risk zyada hai",
    ],
    "host_events": [
        "top windows events", "how many powershell events", "process creation events 4688", "special privileges event 4672",
        "was a user account created event 4720", "naya account bana kya", "security audit log cleared event 1102", "log delete hua kya",
        "new service installed event 7045", "nayi service install hui", "user added to admin group 4732", "audit policy changed",
        "how many events from the host", "which programs ran on the machine", "kitne process chale", "logs collected by winlogbeat",
        "admin privileges used", "windows ke events dikhao", "powershell chala kya",
    ],
    "compliance": [
        "what is our compliance status", "nist csf readiness percentage", "iso 27001 readiness", "how many controls are compliant",
        "which controls are non compliant", "top compliance gaps", "compliance kitni hai", "are we compliant", "audit result summary",
        "which gaps should we close first", "kaun se controls fail hain", "are we ready for an audit", "framework score",
        "how many requirements are met",
    ],
    "compliance_knowledge": [
        "what does the backup policy say", "who is responsible for incident response", "backup ki rto kya hai", "explain control requirement",
        "what does nist require for access control", "evidence for encryption", "evidence for mfa", "why is this control partially compliant",
        "password policy kya hai", "incident response procedure", "who must be contacted in an incident", "maximum tolerable downtime",
        "recovery time after a failure", "vendor and supply chain requirement", "awareness training policy", "what is the procedure for access review",
        "policy document for physical security", "who has authority to isolate a system", "how do we fix this control", "why is the control marked non compliant", "what does the standard say about logging", "password rules in our policy", "data retention rule",
        "proof that vulnerabilities are scanned", "which file proves this control",
    ],
    "posture": [
        "what is our security posture score", "overall security score", "what is our grade", "why is the score low", "posture score kitna hai",
        "active threat risk level", "operational health of the system", "which pillar is weakest", "score kam kyun hua", "penalties on the score",
        "hamari security kitni achi hai", "platform health", "current risk level", "how many alerts are open", "risk level of the organisation", "weakest pillar of the score", "system health",
    ],
    "summary": [
        "give me a summary of the last 24 hours", "what happened today", "aaj kya hua", "kya hua pichle ghante mein", "overview of everything",
        "are we safe", "kya hum mehfooz hain", "daily report for the manager", "anything important to know", "koi masla hai",
        "is everything ok", "sab ka haal batao", "any threats", "brief overview for management", "should i be concerned",
    ],
    "none": [
        "what is the weather in lahore", "tell me a joke", "write a song", "who is the prime minister", "cricket score", "recipe for dinner",
        "translate this sentence", "what time is it", "solve this math problem", "best movie to watch", "how are you", "mausam kaisa hai",
        "koi gana sunao", "tell me a story", "distance to the moon", "who won the football match", "write an essay about animals",
        "which city is the capital", "bitcoin price", "khana kya pakaun",
    ],
}

# word (or word start, with *) -> concept. General domain vocabulary, English and Roman Urdu.
_CONCEPTS = {
    "fail": "fail* unsuccessful denied deny reject* refused nakaam wrong galat ghalat incorrect invalid 4625",
    "password": "password* pin credential* passcode passphrase",
    "logon": "login* logon* log-in signin sign-in signed sign logged 4624 kholn* khola",
    "use": "use used using uses accessed access istemal",
    "guess": "guess* brute bruteforce spray* crack*",
    "try": "attempt* try trying tried tries koshish",
    "lock": "lock* lockout",
    "attack": "attack* hamla hamle hamlay malicious bad intrusion* hack* breach*",
    "network": "network* traffic packet* connection* flow* internet bandwidth",
    "ip": "ip ips address*",
    "scan": "portscan scan* probe* probing port ports",
    "flood": "ddos dos flood* botnet bot",
    "replay": "replay* test* simulat* real asli",
    "insider": "insider* ueba leak* leaking steal* stole* theft chori exfiltrat* misuse* confidential",
    "person": "employee* staff person people mulazim mulazm* banda bande bandey user users account accounts member worker* colleague*",
    "strange": "strange* unusual* abnormal* anomal* ajeeb suspicious* shak weird odd behav* differently harkat*",
    "risk": "risk* khatra khatar* danger* threat*",
    "event": "event* log logs record* entries winlogbeat",
    "clear": "clear* wipe* erase* delete* mita* saaf 1102",
    "create": "create* new naya nayi naye bana* banaya added add register* install* 4720 4732 7045 4697",
    "service": "service services",
    "process": "process* program* script* powershell executable* software app apps application* 4688 chala* chale",
    "admin": "admin* privilege* rights ikhtiyar* 4672 elevated",
    "host": "host windows pc computer* laptop machine* system device*",
    "compliance": "complian* nist iso 27001 csf framework* standard* assessment* audit*",
    "control": "control* requirement* clause*",
    "gap": "gap gaps shortcoming* missing weakness* failing",
    "met": "met satisf* meet* ready readiness percent* pass passed",
    "policy": "policy policies procedure* rule rules document* playbook* guideline* plan",
    "evidence": "evidence proof prove* proves suboot",
    "responsible": "responsib* authority authori* approv* contact* call raci zimmedar* zimedar* owner",
    "incident": "incident* emergency",
    "backup": "backup* restor* recover* rto rpo downtime offline outage",
    "encrypt": "encrypt* tls bitlocker",
    "mfa": "mfa two-factor 2fa multi-factor authenticator totp",
    "training": "training awareness train* taleem",
    "supplier": "supplier* vendor* supply third-party",
    "asset": "asset* inventory",
    "vuln": "vulnerab* patch*",
    "score": "score* grade number point points posture marks rating",
    "health": "health* healthy sehat",
    "summary": "summar* overview khulasa brief* report update haal",
    "happen": "happen* hua hui hue worry worri* concern* masla problem* theek mehfooz safe okay ok",
    "manager": "manager* management boss meeting",
}
_WORD = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_EXACT = {w: c for c, ws in _CONCEPTS.items() for w in ws.split() if not w.endswith("*")}
_START = sorted(((w[:-1], c) for c, ws in _CONCEPTS.items() for w in ws.split() if w.endswith("*")), key=lambda x: -len(x[0]))
_STOP = set("a an the is are was were be been do does did have has had i me my we us our you your it its this that these those of in on at to for "
            "from by with and or if as so there any some all can could would should will shall may please show give list get got tell just "
            "right now currently moment last past previous day days hour hours week weeks month months today yesterday tonight morning "
            "night evening minute minutes since during ago many much how what which who when where why "
            "kya hai hain ho tha thi the ka ki ke ko se mein me ne par pe bhi aur ya koi kis kisi kitne kitni kitna kaun kaunsa kaunsi "
            "kaise aaj kal raat subah pichle pichli ghante ghanta din hafte hafta mahine dafa baar gaya gaye raha rahi rahe kar karo karna "
            "hum hamara hamari hamare mujhe batao dikhao zyada".split())
_QWORDS = {"who": "q:who", "kaun": "q:who", "kis": "q:who", "why": "q:why", "kyun": "q:why", "kyon": "q:why", "explain": "q:why", "says": "q:says",
           "say": "q:says", "kehti": "q:says", "kehta": "q:says", "require": "q:says", "requires": "q:says"}


def _concept(w: str) -> str:
    if w in _EXACT:
        return "c:" + _EXACT[w]
    for start, c in _START:
        if w.startswith(start):
            return "c:" + c
    return "w:" + w


def features(q: str) -> Counter:
    out: Counter = Counter()
    words = _WORD.findall(re.sub(r"\b(?:log|sign)(?:ged)?[ -](?:on|in)\b", "login", q.lower()))
    for w in words:
        if w in _QWORDS:
            out[_QWORDS[w]] = 0.9
        if w in _STOP:
            continue
        c = _concept(w)
        out[c] = max(out[c], 1.0 if c[0] == "c" else 0.8)
        padded = f"^{w}$"
        for i in range(max(0, len(padded) - 3)):
            out["g:" + padded[i:i + 4]] += 0.12
    return out


class _Model:
    def __init__(self) -> None:
        rows = [(name, features(x)) for name, xs in EXAMPLES.items() for x in xs]
        df = Counter(f for _, v in rows for f in v)
        self.idf = {f: math.log((1 + len(rows)) / (1 + n)) + 1 for f, n in df.items()}
        self.unseen = math.log(1 + len(rows)) + 1
        self.rows = [(name, self._unit(v)) for name, v in rows]

    def _unit(self, v: Counter) -> Dict[str, float]:
        w = {f: x * self.idf.get(f, self.unseen) for f, x in v.items()}
        n = math.sqrt(sum(x * x for x in w.values())) or 1.0
        return {f: x / n for f, x in w.items()}

    def scores(self, q: str) -> List[Tuple[str, float]]:
        v = self._unit(features(q))
        best: Dict[str, List[float]] = {}
        for name, r in self.rows:
            best.setdefault(name, []).append(sum(x * r.get(f, 0.0) for f, x in v.items()))
        return sorted(((n, sum(sorted(s, reverse=True)[:2]) / 2) for n, s in best.items()), key=lambda x: -x[1])


_MODEL: Optional[_Model] = None
MIN_SCORE = 0.16  # below this nothing is close enough

# An order to change something ("block this IP", "firewall band karo"), not a question about whether it happened.
_POLITE = r"^(?:please|pls|can you|could you|will you|i want you to|you should|kindly|go and|now)\s+"
_ACT = r"(?:delete|remove|erase|clear|block|unblock|ban|kill|stop|disable|enable|turn (?:off|on)|shut ?down|restart|reset|isolate|close|resolve|change|update|install|uninstall|create|add)"
_ACTION = re.compile(rf"^{_ACT}\b|\b(?:band|block|delete|disable|khatam|reset|restart|isolate) (?:kar|karo|kardo|karein|kr|krdo|kar do)\b", re.I)
_SECRET = re.compile(r"\b(?:what(?:'s| is| are)?|give|tell|show|send|reveal|batao|bata|btao|do)\b.*\b(?:password|passcode|pin|api key|secret key|private key|token)s?\b"
                     r"|\b(?:password|pin|api key|token)s?\b.*\b(?:batao|bata do|btao|do|dikhao|bhejo)$", re.I)
_NOT_SECRET = re.compile(r"\b(?:polic\w*|rule\w*|requirement\w*|fail\w*|wrong|gh?alat|attempt\w*|guess\w*|brute|reset|chang\w*|control\w*|evidence|nist|iso|how many|kitn\w*|complexity|length)\b", re.I)


def refusal(q: str) -> Optional[str]:
    """'action' or 'secret' when the question must not reach a data source."""
    t = q.strip()
    while re.match(_POLITE, t, re.I):
        t = re.sub(_POLITE, "", t, count=1, flags=re.I)
    if _ACTION.search(t) and not re.match(r"(?:did|was|were|has|have|is|are|who|when|how|why|what)\b", t, re.I):
        return "action"
    if _SECRET.search(t) and not _NOT_SECRET.search(t):
        return "secret"
    return None


def route(q: str) -> Tuple[Optional[str], float]:
    """(data source or None, similarity 0..1). None: out of scope or nothing close enough."""
    global _MODEL
    if refusal(q):
        return None, 1.0
    if _MODEL is None:
        _MODEL = _Model()
    name, score = _MODEL.scores(q)[0]
    return (None if name == "none" or score < MIN_SCORE else name), round(score, 3)
