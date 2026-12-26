"""The short fixed list of web domains. Everything else is only counted as "a visit" and its name is dropped at once."""
JOB = ("monster.com", "simplyhired.com", "job-hunt.org", "jobhuntersbible.com", "careerbuilder.com", "indeed.com", "linkedin.com", "craigslist.org",
       "glassdoor.com", "dice.com", "ziprecruiter.com", "hotjobs.com", "snagajob.com", "usajobs.gov", "jobs.com", "rozee.pk", "mustakbil.com")
CLOUD = ("dropbox.com", "drive.google.com", "onedrive.live.com", "box.com", "mega.nz", "mega.co.nz", "mediafire.com", "4shared.com",
         "wetransfer.com", "icloud.com", "wikileaks.org")
WEBMAIL = ("mail.google.com", "gmail.com", "mail.yahoo.com", "outlook.live.com", "hotmail.com", "mail.live.com", "mail.aol.com", "proton.me", "gmx.com")
KIND = {**{d: "job" for d in JOB}, **{d: "cloud" for d in CLOUD}, **{d: "webmail" for d in WEBMAIL}}
LIST = JOB + CLOUD + WEBMAIL


def match(host: str):
    """the list entry that is this host or a parent of it, else None"""
    parts = host.lower().rstrip(".").split(".")
    for i in range(len(parts) - 1):
        name = ".".join(parts[i:])
        if name in KIND:
            return name
    return None
