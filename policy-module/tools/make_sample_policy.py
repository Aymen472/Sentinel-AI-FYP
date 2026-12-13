"""Generate docs/sample_policy_sentinel_lab.docx: a realistic ~2-page policy for an INVENTED organisation.

"Sentinel Lab" is fictional. The document mixes measurable rules (which the extractor should find) with a
few vague/non-measurable requirements (which must surface as "manual" rules), to exercise the full flow.
Run:  phase-6/.venv-phase6/Scripts/python.exe policy-module/tools/make_sample_policy.py
"""

from pathlib import Path

import docx
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Pt, RGBColor

OUT = Path(__file__).resolve().parents[2] / "docs" / "sample_policy_sentinel_lab.docx"

SECTIONS = [
    ("1. Purpose and Scope", [
        "This policy sets the minimum information security requirements for Sentinel Lab, a fictional critical "
        "national infrastructure (CNI) monitoring laboratory used for academic research.",
        "It applies to all staff, contractors and systems that store or process Sentinel Lab data, including the "
        "Security Operations Centre (SOC) workstations, the SIEM platform and supporting servers.",
    ]),
    ("2. Passwords and Account Lockout", [
        "Passwords must be at least 12 characters long and must combine letters, numbers and symbols.",
        "User passwords shall expire every 90 days and must not reuse any of the previous five passwords.",
        "Accounts must be locked after 5 consecutive failed login attempts.",
    ]),
    ("3. Multi-Factor Authentication", [
        "Multi-factor authentication (MFA) is required for all remote access to SOC web applications.",
        "MFA must also be enabled for all administrator and other privileged accounts.",
    ]),
    ("4. Logging and Monitoring", [
        "Security logs and audit records must be retained for at least 90 days to support investigations.",
        "Anti-malware software must be installed and enabled on all endpoints, with real-time protection switched on.",
    ]),
    ("5. Backup and Recovery", [
        "Daily backups of the SIEM (Elasticsearch) data must be performed.",
        "Backup copies must be kept off-site, in a separate location from the primary system.",
    ]),
    ("6. Cryptography and Network Security", [
        "Data in transit must be encrypted using TLS 1.2 or higher.",
    ]),
    ("7. Session Management", [
        "User sessions and workstations shall lock automatically after 15 minutes of inactivity.",
    ]),
    ("8. Access Control and Review", [
        "Privileged access rights must be reviewed at least every 90 days by the system owner.",
    ]),
    ("9. Vulnerability and Patch Management", [
        "Critical security patches must be installed within 14 days of release.",
    ]),
    ("10. Removable Media", [
        "The use of USB removable storage devices is prohibited on SOC workstations.",
    ]),
    ("11. General Responsibilities", [
        "All employees must complete security awareness training as appropriate to their role.",
        "Information assets shall be handled in line with their classification.",
        "Security incidents must be reported promptly to the SOC.",
        "Exceptions to this policy must be approved in writing by the Information Security Manager.",
    ]),
]


def main() -> None:
    d = docx.Document()
    st = d.styles["Normal"]
    st.font.name = "Calibri"
    st.font.size = Pt(11)

    t = d.add_heading("Sentinel Lab - Information Security Policy", level=0)
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p = d.add_paragraph("FICTIONAL SAMPLE for the Sentinel-AI FYP policy-compliance module test. Not a real organisation.")
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.runs[0].italic = True
    p.runs[0].font.color.rgb = RGBColor(0x88, 0x22, 0x22)

    table = d.add_table(rows=4, cols=2)
    table.style = "Light Grid Accent 1"
    for row, (k, v) in zip(table.rows, [("Document ID", "SL-ISP-001"), ("Version", "1.0 (sample)"),
                                         ("Owner", "Information Security Manager, Sentinel Lab"),
                                         ("Review cycle", "Annual")]):
        row.cells[0].text, row.cells[1].text = k, v

    for head, paras in SECTIONS:
        d.add_heading(head, level=1)
        for txt in paras:
            d.add_paragraph(txt)

    d.add_heading("12. Approval", level=1)
    d.add_paragraph("Approved by the Sentinel Lab steering group. This sample has no legal or regulatory standing.")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    d.save(OUT)
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
