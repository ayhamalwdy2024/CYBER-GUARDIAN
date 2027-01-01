"""Checks translations, validation and a real scan of a test service. Run: python3 -m unittest discover tests"""
import ipaddress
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
                mock.patch.object(scanner, "link_layer", lambda *a: {"192.168.77.5": "3C:EF:8C:00:00:01"}), \
                mock.patch.object(scanner, "onvif_hosts", lambda s: set()), \
                mock.patch.object(scanner, "this_computer", lambda: {
                    "name": "pc", "ip": "192.168.77.9", "net": ipaddress.ip_network("192.168.77.0/28")}), \
                mock.patch.object(scanner, "hostname", lambda ip: ""):
            store = Store(folder)
            store.update_settings({"range": "192.168.77.0/28"})
            s = scanner.Scanner(store)
            s._run(scanner.parse_range("192.168.77.0/28"), store.settings)
            [d, own] = store.data["devices"]
            self.assertEqual((own["hostname"], own["self"], own["known"], d["self"]), ("pc", True, True, False))
            self.assertEqual((d["ip"], d["type"], d["vendor"], d["camera"]["confidence"]),
                             ("192.168.77.5", "camera", "Dahua", "high"))
            self.assertIn("rtsp", {f["code"] for f in store.data["findings"]})
            s.set_known(d["ip"], True)
            self.assertNotIn("unknown", {f["code"] for f in store.data["findings"]})
            self.assertEqual(Store(folder).data["devices"][0]["ip"], "192.168.77.5")
            # The device leaves: one missing answer is not enough, two are.
            store.update_settings({"consent": True})
            with mock.patch.object(scanner, "link_layer", lambda *a: {}):
                s.check(False)
                self.assertTrue(store.data["devices"][0]["online"])
                s.check(False)
                self.assertFalse(store.data["devices"][0]["online"])
                self.assertEqual(store.data["findings"], [])
            s.check(True)
            self.assertTrue(store.data["devices"][0]["online"])
            self.assertEqual(len(store.data["devices"]), 2)
            # Other hardware on the same address is a different device.
            with mock.patch.object(scanner, "link_layer", lambda *a: {"192.168.77.5": "AA:BB:CC:00:00:02"}):
                s.check(False)
            self.assertEqual(store.data["devices"][0]["mac"], "AA:BB:CC:00:00:02")
        server.close()

    def test_old_results_are_dropped(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "state.json").write_text('{"devices": [{"ip": "1"}], "known": ["A"], "score": 5}')
            data = Store(folder).data
            self.assertEqual((data["devices"], data["known"], data["score"]), ([], ["A"], None))

    def test_proxy_answers_are_not_devices(self):
        found = {f"192.168.77.{i}": "AA:AA:AA:00:00:01" for i in range(1, 15)}
        me = {"name": "pc", "ip": "", "net": None}
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(scanner, "probe", lambda ip, p, t: ("open", 1.0) if (ip, p) == ("192.168.77.1", 80) else ("filtered", None)), \
                mock.patch.object(scanner, "onvif_hosts", lambda s: set()), \
                mock.patch.object(scanner, "exchange", lambda *a: ""), \
                mock.patch.object(scanner, "hostname", lambda ip: ""):
            store = Store(folder)
            devices, _ = scanner.Scanner(store)._inspect(found, me, store.settings, scanner.parallel, lambda: False)
            self.assertEqual([d["ip"] for d in devices], ["192.168.77.1"])

    def test_names(self):
        msg = (b"\0\1\x84\0\0\1\0\1\0\0\0\0\x019\4arpa\0\0\x0c\0\1\xc0\x0c\0\x0c\0\1\0\0\0\x09\0\x0d"
               b"\5phone\5local\0")
        self.assertEqual(scanner.parse_pointer(msg), "phone")
        for i in range(len(msg)):  # damaged answers must not crash
            scanner.parse_pointer(msg[:i])
        names = b"\0" * 56 + b"\2WORKGROUP      \0\x80\0LAPTOP-7       \0\4\0"
        self.assertEqual(scanner.parse_netbios(names), "LAPTOP-7")

    def test_language_is_remembered(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(Store(folder).settings["language"], "en")
            Store(folder).update_settings({"language": "ar"})
            Store(folder).update_settings({"language": "xx"})
            self.assertEqual(Store(folder).settings["language"], "ar")

    def test_score(self):
        d = {"ip": "1", "known": True, "online": True, "ports": [{"port": 23}, {"port": 80}]}
        findings, score = assess([d])
        self.assertEqual([f["code"] for f in findings], ["telnet", "http"])
        self.assertEqual(score, 83)


if __name__ == "__main__":
    unittest.main()
