"""Two alert levels. Added after the blind tests, so results that use it are not blind. site_monitor.py itself is unchanged."""
import numpy as np

from site_monitor import WINDOW

URGENT = {"mac_conflict", "broken_modbus", "new_function", "new_register", "slow_answers", "late_answer", "new_status", "value_step", "value_range", "high_rate"}


def level(check):
    """'urgent': the control traffic itself is affected. 'review': something new on the network that an operator should approve."""
    return "urgent" if check in URGENT else "review"


def unknown_controllers(monitor, p):
    """Windows in which a sender that was never seen while learning sends Modbus requests. Always urgent."""
    m = (p["src"] != 0) & (p["dp"] == 502) & (p["nfr"] > 0)
    m = m & ~np.isin(p["src"], monitor.ips)
    return np.unique(((p["ts"][m] - p["ts"].min()) // WINDOW).astype("i8"))
