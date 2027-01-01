"""Traffic counters of this computer. Returns None where the system hides them."""
import re
import subprocess
import sys
import time


def _linux():
    rx = tx = prx = ptx = 0
    with open("/proc/net/dev", encoding="ascii", errors="replace") as f:
        for line in f.readlines()[2:]:
            name, _, rest = line.partition(":")
            v = rest.split()
            # Skip loopback and virtual interfaces, whose traffic would be counted twice.
            if len(v) < 10 or re.match(r"(lo|docker|veth|br-|virbr|tun|tap)", name.strip()):
                continue
            rx, prx, tx, ptx = rx + int(v[0]), prx + int(v[1]), tx + int(v[8]), ptx + int(v[9])
    return rx, tx, prx, ptx


def _windows():
    out = subprocess.run(["netstat", "-e"], capture_output=True, timeout=5,
                         creationflags=0x08000000).stdout.decode("ascii", "replace")
    # The labels are translated by Windows, so rely on the order of the number rows.
    rows = [tuple(map(int, m)) for m in re.findall(r"(\d+)\s+(\d+)\s*$", out, re.M)]
    return rows[0][0], rows[0][1], rows[1][0] + rows[2][0], rows[1][1] + rows[2][1]


def _mac():
    out = subprocess.run(["netstat", "-ibn"], capture_output=True, text=True, timeout=5).stdout
    rx = tx = prx = ptx = 0
    for line in out.splitlines():
        v = line.split()
        if len(v) >= 10 and v[2].startswith("<Link") and v[0].startswith("en"):
            n = v[-7:]
            prx, rx, ptx, tx = prx + int(n[0]), rx + int(n[2]), ptx + int(n[3]), tx + int(n[5])
    return rx, tx, prx, ptx


def counters():
    try:
        read = {"win32": _windows, "darwin": _mac}.get(sys.platform, _linux)
        rx, tx, prx, ptx = read()
        return {"rx": rx, "tx": tx, "prx": prx, "ptx": ptx, "t": time.time()}
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None
