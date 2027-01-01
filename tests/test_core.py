"""Checks translations, validation and a real scan of a test service. Run: python3 -m unittest discover tests"""
import json
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from guardian import scanner  # noqa: E402
from guardian.assess import RULES, assess  # noqa: E402
from guardian.errors import AppError  # noqa: E402
from guardian.store import Store  # noqa: E402

LOCALES = {c: json.loads((ROOT / "locales" / f"{c}.json").read_text("utf-8")) for c in ("en", "ar", "de")}
FORMS = {"en": {"one", "other"}, "de": {"one", "other"}, "ar": {"zero", "one", "two", "few", "many", "other"}}
base = lambda k: re.sub(r"_(zero|one|two|few|many|other)$", "", k)


class Translations(unittest.TestCase):
    def test_same_keys_everywhere(self):
        want = {base(k) for k in LOCALES["en"]}
        for code, d in LOCALES.items():
            self.assertEqual({base(k) for k in d}, want, code)
            self.assertFalse([k for k, v in d.items() if not v.strip()], code)

    def test_plural_forms_complete(self):
        for code, d in LOCALES.items():
            for name in {base(k) for k in d if k != base(k)}:
                self.assertEqual({k.rsplit("_", 1)[1] for k in d if base(k) == name}, FORMS[code], (code, name))

    def test_same_placeholders(self):
        for code, d in LOCALES.items():
            for k, v in d.items():
                if k == base(k):
                    self.assertEqual(set(re.findall(r"{\w+}", v)), set(re.findall(r"{\w+}", LOCALES["en"][k])), (code, k))

    def test_every_used_key_exists(self):
        keys = set()
        for name in ("views", "app", "report", "i18n"):
            text = (ROOT / "web" / f"{name}.js").read_text("utf-8")
            keys |= set(re.findall(r"'((?:app|nav|act|dash|port|level|sev|traffic|unit|dev|type|scan|count|cam|mon|sec|find|note|rep|set|dlg|ok|err|help|about)\.[\w.]+)'", text))
        missing = [k for k in keys if k not in {base(x) for x in LOCALES["en"]}]
        self.assertFalse(missing)
        for code in {c for c, _ in RULES.values()} | {"http", "unknown"}:
            for part in ("title", "desc", "fix"):
                self.assertIn(f"find.{code}.{part}", LOCALES["en"])


class Ranges(unittest.TestCase):
    def check(self, text, code):
        with self.assertRaises(AppError) as e:
            scanner.parse_range(text)
        self.assertEqual(e.exception.code, code)

    def test_validation(self):
        self.assertEqual(str(scanner.parse_range("192.168.1.7/24")), "192.168.1.0/24")
        self.check("hello", "range")
        self.check("8.8.8.0/24", "public")
        self.check("10.0.0.0/8", "large")
        self.check("192.0.0.0/8", "public")


class Scanning(unittest.TestCase):
    def test_scan_finds_camera_like_service(self):
        import socket
        server = socket.create_server(("127.0.0.1", 0))

        def serve():
            while True:
                try:
                    c, _ = server.accept()
                except OSError:
                    return
                with c:
                    c.settimeout(1)
                    try:
                        if c.recv(500).startswith(b"OPTIONS"):
                            c.sendall(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n")
                    except OSError:
                        pass
        threading.Thread(target=serve, daemon=True).start()
        port = server.getsockname()[1]
        real = scanner.socket.create_connection
        # 192.168.77.5 stands for the test service, every other address stays silent.

        def connect(addr, timeout=None):
            if addr == ("192.168.77.5", 554):
                return real(("127.0.0.1", port), timeout)
            if addr[0] == "192.168.77.5":
                raise ConnectionRefusedError
            raise TimeoutError
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(scanner.socket, "create_connection", connect), \
                mock.patch.object(scanner, "arp_table", lambda: {"192.168.77.5": "3C:EF:8C:00:00:01"}), \
                mock.patch.object(scanner, "onvif_hosts", lambda s: set()), \
                mock.patch.object(scanner, "local_ip", lambda: None), \
                mock.patch.object(scanner, "hostname", lambda ip: ""):
            store = Store(folder)
            store.update_settings({"range": "192.168.77.0/28"})
            s = scanner.Scanner(store)
            s._run(scanner.parse_range("192.168.77.0/28"), store.settings)
            [d] = store.data["devices"]
            self.assertEqual((d["ip"], d["type"], d["vendor"], d["camera"]["confidence"]),
                             ("192.168.77.5", "camera", "Dahua", "high"))
            self.assertIn("rtsp", {f["code"] for f in store.data["findings"]})
            s.set_known(d["ip"], True)
            self.assertNotIn("unknown", {f["code"] for f in store.data["findings"]})
            self.assertEqual(Store(folder).data["devices"][0]["ip"], "192.168.77.5")
        server.close()

    def test_language_is_remembered(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(Store(folder).settings["language"], "en")
            Store(folder).update_settings({"language": "ar"})
            Store(folder).update_settings({"language": "xx"})
            self.assertEqual(Store(folder).settings["language"], "ar")

    def test_score(self):
        d = {"ip": "1", "known": True, "ports": [{"port": 23}, {"port": 80}]}
        findings, score = assess([d])
        self.assertEqual([f["code"] for f in findings], ["telnet", "http"])
        self.assertEqual(score, 83)


if __name__ == "__main__":
    unittest.main()
