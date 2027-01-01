"""The new dashboard page: every element and API it uses must exist, and nothing of the old page may be missing."""
import re
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "phase-6" / "src"
APP = (SRC / "app.py").read_text(encoding="utf-8")
HTML = (SRC / "static" / "dashboard.html").read_text(encoding="utf-8")
JS = (SRC / "static" / "dashboard.js").read_text(encoding="utf-8")
CONSOLE = (SRC / "static" / "console.js").read_text(encoding="utf-8")
CLASSIC = APP[APP.index('DASHBOARD_HTML = r"""'):APP.index("class DashboardHandler")]
IDS = set(re.findall(r'\bid="([\w-]+)"', HTML))
MADE_BY_SCRIPT = {"loginExpired", "dlgNo", "dlgT", "drawerX"}


class DashboardPages(unittest.TestCase):
    def test_every_element_the_scripts_use_exists(self):
        used = set(re.findall(r"getElementById\('([\w-]+)'\)", JS)) | set(re.findall(r"\$\('([\w-]+)'\)", CONSOLE + JS))
        assert used - IDS - MADE_BY_SCRIPT == set()
        assert len(re.findall(r'\bid="([\w-]+)"', HTML)) == len(IDS)  # no id twice

    def test_every_view_has_a_menu_entry_and_a_section(self):
        views = re.search(r"const VIEWS = \[(.+?)\]", CONSOLE).group(1).replace("'", "").split(", ")
        assert views == re.findall(r'data-view="(\w+)"', HTML)
        assert all(f"view-{v}" in IDS for v in views)

    def test_same_apis_as_the_classic_page_and_all_are_served(self):
        api = lambda s: set(re.findall(r"/api/[a-z\-/]+", s))  # noqa: E731
        new = {"/api/settings", "/api/activity-log", "/api/assessment-reports", "/api/assessment-reports/", "/api/endpoint-evidence"}  # only on the new page
        assert api(JS + CONSOLE) - new == api(CLASSIC[CLASSIC.index("<script>"):])
        server = APP.replace(CLASSIC, "")
        for path in api(JS + CONSOLE):
            assert path.rstrip("/") in server

    def test_every_function_of_the_classic_page_is_still_there(self):
        names = lambda s: set(re.findall(r"function (\w+)\(", s))  # noqa: E731
        replaced = {"setAlertFilter", "triageLabel", "showTab"}  # by the filter boxes, the status words and the side menu
        assert names(CLASSIC) - names(JS + CONSOLE) == replaced

    def test_decision_line_is_the_same_text_as_on_the_classic_page(self):
        for text in ("Decision: v11m combo (v11j, v4 = second opinion)", "v4 second opinion:", "decided by v11j (fallback: no combo score)",
                     "Why (SHAP): ", "DRY-RUN · not executed", "NOT WATCHING: the detector has stopped answering"):
            assert text in JS and text in CLASSIC

    def test_ids_inside_click_handlers_are_cleaned(self):
        for script in (JS, CONSOLE):
            for handler in re.findall(r'onclick="(\w+\([^"]*\$\{[^"]*)"', script):
                assert "esc(" not in handler, handler  # HTML escaping does not protect a JavaScript string

    def test_only_named_files_are_served(self):
        block = APP[APP.index("PAGE_FILES = {"):APP.index("}", APP.index("PAGE_FILES = {"))]
        names = re.findall(r'\("([\w.]+)", "', block)
        assert sorted(names) == ["console.js", "dashboard.css", "dashboard.html", "dashboard.js"]
        assert all((SRC / "static" / n).is_file() for n in names)
        assert "STATIC_DIR / name" in APP and 'path == "/classic"' in APP


if __name__ == "__main__":
    unittest.main()
