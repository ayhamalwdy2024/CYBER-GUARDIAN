"""Turns open ports into findings. Only codes are stored; the interface translates them."""
RULES = {21: ("ftp", "medium"), 23: ("telnet", "high"), 445: ("smb", "low"),
         554: ("rtsp", "medium"), 8554: ("rtsp", "medium"), 1883: ("mqtt", "medium"),
         3306: ("database", "medium"), 5432: ("database", "medium"),
         6379: ("database", "high"), 27017: ("database", "high"),
         3389: ("rdp", "medium"), 5555: ("adb", "high"), 5900: ("vnc", "high")}
WEIGHT = {"high": 15, "medium": 6, "low": 2, "info": 0}
ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def assess(devices):
    found = []
    for d in devices:
        if not d["online"]:
            continue
        ports = {p["port"] for p in d["ports"]}
        for port in sorted(ports):
            if port in RULES:
                code, severity = RULES[port]
                found.append({"code": code, "severity": severity, "ip": d["ip"], "port": port})
        plain = sorted(ports & {80, 8080, 8000})
        if plain and not ports & {443, 8443}:
            found.append({"code": "http", "severity": "low", "ip": d["ip"], "port": plain[0]})
        if not d["known"]:
            found.append({"code": "unknown", "severity": "info", "ip": d["ip"], "port": None})
    found.sort(key=lambda f: ORDER[f["severity"]])
    return found, max(0, 100 - sum(WEIGHT[f["severity"]] for f in found))
