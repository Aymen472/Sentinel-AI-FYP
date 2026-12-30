"""Safe demo activity on the test database (made-up data), to show each alert. Usage: demo_activity.py [normal|attack]"""
import sys

from setup_db import psql


def normal() -> None:
    for i in range(1, 11):
        psql("demo_service", f"SELECT * FROM citizens WHERE cnic = '99999-{i:07d}-{i % 10}';", app="counter")


def attack() -> None:
    psql("demo_clerk", "SELECT * FROM citizens;", app="office")                              # bulk_read (and odd_hours)
    psql("demo_clerk", "COPY citizens (cnic, full_name) TO STDOUT;", app="office")           # table_export
    psql("demo_clerk", "SELECT * FROM biometric_refs;\n" * 3, app="office")                  # denied_access
    for _ in range(5):
        psql("demo_admin", "SELECT 1;", pw="wrong-on-purpose")                               # failed_logins
    psql("demo_admin", "ALTER ROLE demo_admin VALID UNTIL 'infinity';")                      # permission_change
    psql("demo_admin", "ALTER SYSTEM SET log_statement = 'none';")                           # log_settings (refused)


if __name__ == "__main__":
    {"normal": normal, "attack": attack}[sys.argv[1] if len(sys.argv) > 1 else "normal"]()
