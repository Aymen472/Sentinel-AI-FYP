"""Research rules v3 = live 2.5 + away_mail (web_mail_v1, unchanged) + job_usb_v3 + cloud_upload. Pure functions, own past only, no model.

  job_usb_v3    sign 1, either: at least 2 job sites in 7 days that are new for the user (56 days), or at least 20 visits to job sites in 7 days and
                at least 2 x the user's own weekly mean of the 56 days before. Sign 2: within 30 days a USB plug-in with at least 5 in 7 days.
                At most one alert per 30 days.
  cloud_upload  at least 2 uploads to cloud-storage sites on one day, and no upload to one in the 56 days before (at least 28 days recorded)."""
SITES, VISITS, FACTOR, WINDOW, UPLOADS, PAST, RECORD, WEEK = 2, 20, 2.0, 30, 2, 56, 28, 7


def surge_days(visits, first):
    """visits: day -> number of job-site visits"""
    out = []
    for d in sorted(k for k, v in visits.items() if v):
        start = d - WEEK + 1
        if start - first < RECORD: continue
        base = max(first, start - PAST)
        own = sum(visits.get(i, 0) for i in range(base, start)) / ((start - base) / 7)
        now = sum(visits.get(i, 0) for i in range(start, d + 1))
        if now >= VISITS and now >= FACTOR * own: out.append(d)
    return out


def upload_days(uploads, first):
    days = sorted(d for d, v in uploads.items() if v)
    return [d for d in days if uploads[d] >= UPLOADS and d - first >= RECORD and not any(d - PAST <= e < d for e in days)]
