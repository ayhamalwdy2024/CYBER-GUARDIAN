"""Settings and scan results, kept in one folder on this computer."""
import json
import os
import threading
from pathlib import Path

LANGUAGES = ("en", "ar", "de")
DEFAULTS = {"language": "en", "range": "", "profile": "quick", "timeout": 600,
            "demo": False, "consent": False, "watch": True}
EMPTY = {"devices": [], "findings": [], "notes": [], "history": [], "known": [],
         "score": None, "range": "", "ports": {"open": 0, "closed": 0, "filtered": 0},
         "format": 2}  # version 1 could contain devices that were never there


class Store:
    def __init__(self, folder=None):
        self.folder = Path(folder or os.environ.get("CYBER_GUARDIAN_HOME")
                           or Path.home() / ".cyber-guardian")
        self.folder.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.settings = {**DEFAULTS, **self._read("settings.json")}
        if self.settings["language"] not in LANGUAGES:
            self.settings["language"] = "en"
        saved = self._read("state.json")
        if saved.get("format", 1) < EMPTY["format"]:
            saved = {"known": saved.get("known", [])}
        self.data = {**json.loads(json.dumps(EMPTY)), **saved}

    def _read(self, name):
        try:
            value = json.loads((self.folder / name).read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write(self, name, value):
        temp = self.folder / (name + ".tmp")
        temp.write_text(json.dumps(value, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(temp, self.folder / name)

    def save(self):
        with self.lock:
            self._write("state.json", self.data)

    def update_settings(self, new):
        """Keep only known keys with valid values."""
        with self.lock:
            s = self.settings
            if new.get("language") in LANGUAGES:
                s["language"] = new["language"]
            if new.get("profile") in ("quick", "full"):
                s["profile"] = new["profile"]
            if isinstance(new.get("range"), str):
                s["range"] = new["range"].strip()[:43]
            if type(new.get("timeout")) is int:
                s["timeout"] = max(200, min(3000, new["timeout"]))
            for key in ("demo", "consent", "watch"):
                if isinstance(new.get(key), bool):
                    s[key] = new[key]
            self._write("settings.json", s)

    def clear(self):
        with self.lock:
            self.data = json.loads(json.dumps(EMPTY))
            self.save()
