"""Device discovery with ordinary connections. Never signs in, never leaves private networks."""
import ipaddress
import re
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .assess import assess
from .errors import AppError

SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "NetBIOS", 443: "HTTPS",
    445: "SMB", 554: "RTSP", 631: "IPP", 1883: "MQTT", 3306: "MySQL", 3389: "RDP",
    5000: "UPnP", 5432: "PostgreSQL", 5555: "ADB", 5900: "VNC", 6379: "Redis",
    8000: "HTTP", 8080: "HTTP", 8443: "HTTPS", 8554: "RTSP", 8883: "MQTTS",
    9100: "JetDirect", 27017: "MongoDB", 37777: "Dahua DVR", 34567: "DVR"}
QUICK = [21, 22, 23, 53, 80, 443, 445, 554, 3389, 5900, 8000, 8080, 8554, 9100]
PROFILES = {"quick": QUICK, "full": sorted(SERVICES)}
PROBE = (80, 443, 22, 445, 53, 554, 8080)
MAX_HOSTS = 1024
# A short list of well-known prefixes. An empty vendor only means "not in this list".
VENDORS = {
    "44:19:B6": "Hikvision", "C0:56:E3": "Hikvision", "28:57:BE": "Hikvision",
    "BC:AD:28": "Hikvision", "4C:BD:8F": "Hikvision", "3C:EF:8C": "Dahua",
    "90:02:A9": "Dahua", "4C:11:BF": "Dahua", "E0:50:8B": "Dahua", "00:40:8C": "Axis",
    "AC:CC:8E": "Axis", "B8:A4:4F": "Axis", "EC:71:DB": "Reolink",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi"}
CAMERA_VENDORS = {"Hikvision", "Dahua", "Axis", "Reolink"}
CAMERA_WORDS = re.compile(
    r"hikvision|dahua|reolink|foscam|amcrest|axis communications|ip ?camera|ipcam|netcam|"
    r"network camera|webcam|nvr|dvr", re.I)
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
NO_WINDOW = {"creationflags": 0x08000000} if sys.platform == "win32" else {}


def local_ip():
    """Address of the active interface. A UDP connect sends no packet."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            ip = s.getsockname()[0]
        except OSError:
            return None
    return ip if any(ipaddress.ip_address(ip) in n for n in PRIVATE) else None


def parse_range(text):
    text = (text or "").strip()
    if not text:
        ip = local_ip()
        if not ip:
            raise AppError("nonetwork")
        text = ip + "/24"
    try:
        net = ipaddress.IPv4Network(text, strict=False)
    except ValueError:
        raise AppError("range", example="192.168.1.0/24") from None
    if not any(net.subnet_of(p) for p in PRIVATE):
        raise AppError("public")
    if net.num_addresses > MAX_HOSTS:
        raise AppError("large", max=MAX_HOSTS)
    return net


def probe(ip, port, timeout):
    """Returns (state, milliseconds). A refused connection proves the host is there."""
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout):
            return "open", (time.perf_counter() - start) * 1000
    except ConnectionRefusedError:
        return "closed", (time.perf_counter() - start) * 1000
    except OSError:
        return "filtered", None


def arp_table():
    table = {}
    try:
        with open("/proc/net/arp", encoding="ascii") as f:
            lines = f.read()
    except OSError:
        try:
            lines = subprocess.run(["arp", "-a"], capture_output=True, timeout=10,
                                   **NO_WINDOW).stdout.decode("ascii", "replace")
        except (OSError, subprocess.SubprocessError):
            return table
    for line in lines.splitlines():
        ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        mac = re.search(r"\b([0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})\b", line, re.I)
        if ip and mac:
            value = ":".join(p.zfill(2) for p in re.split("[:-]", mac[1].upper()))
            if value not in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
                table[ip[1]] = value
    return table


def exchange(ip, port, data, limit=8192):
    try:
        with socket.create_connection((ip, port), 2) as s:
            s.settimeout(2)
            s.sendall(data)
            out = b""
            while len(out) < limit:
                part = s.recv(2048)
                if not part:
                    break
                out += part
                if data.startswith(b"OPTIONS"):
                    break
            return out.decode("utf-8", "replace")
    except OSError:
        return ""


def onvif_hosts(source):
    """Asks once by multicast which ONVIF devices are present."""
    message = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:n="http://www.onvif.org/ver10/network/wsdl"><e:Header>'
        '<w:MessageID>uuid:5f0a2c1e-7b0d-4c55-9d3e-0c6a7e11ca3e</w:MessageID>'
        '<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
        '<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>'
        '<e:Body><d:Probe><d:Types>n:NetworkVideoTransmitter</d:Types></d:Probe></e:Body>'
        '</e:Envelope>').encode()
    found = set()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            if source:
                s.bind((source, 0))
            s.settimeout(0.5)
            s.sendto(message, ("239.255.255.250", 3702))
            end = time.time() + 2.5
            while time.time() < end:
                try:
                    data, addr = s.recvfrom(65535)
                    if b"onvif" in data.lower():
                        found.add(addr[0])
                except socket.timeout:
                    continue
    except OSError:
        pass
    return found


def camera_evidence(ip, ports, vendor, onvif):
    """Returns (confidence, evidence) or None."""
    evidence, points = [], 0
    for port in sorted(ports & {554, 8554}):
        reply = exchange(ip, port, f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode())
        if reply.startswith("RTSP/"):
            evidence.append({"code": "rtsp", "params": {"port": port}})
            points += 2
    if ip in onvif:
        evidence.append({"code": "onvif", "params": {}})
        points += 3
    if vendor in CAMERA_VENDORS:
        evidence.append({"code": "vendor", "params": {"vendor": vendor}})
        points += 2
    for port in sorted(ports & {80, 8000, 8080}):
        reply = exchange(ip, port, f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
        hit = CAMERA_WORDS.search(reply)
        if hit:
            evidence.append({"code": "web", "params": {"word": hit[0]}})
            points += 2
            break
    for port in sorted(ports & {37777, 34567}):
        evidence.append({"code": "port", "params": {"port": port}})
        points += 1
    if not points:
        return None
    return {"confidence": "high" if points >= 3 else "medium", "evidence": evidence}


def device_type(ip, ports, camera, vendor, net):
    if camera:
        return "camera"
    if ports & {9100, 631}:
        return "printer"
    if 53 in ports and ports & {80, 443}:
        return "router"
    if ports & {3389, 445}:
        return "computer"
    if ports & {1883, 5555} or vendor == "Raspberry Pi":
        return "iot"
    if 22 in ports:
        return "server"
    return "unknown"


def hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


class Scanner:
    def __init__(self, store):
        self.store = store
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.state = {"running": False, "phase": "", "done": 0, "total": 0}

    def start(self):
        settings = dict(self.store.settings)
        with self.lock:
            if self.state["running"]:
                raise AppError("running")
            net = parse_range(settings["range"])
            self.stop.clear()
            self.state = {"running": True, "phase": "discover", "done": 0, "total": 0}
        threading.Thread(target=self._run, args=(net, settings), daemon=True).start()

    def _map(self, phase, jobs, work, workers=128):
        """Runs jobs in parallel, counts progress and honours stop."""
        jobs = list(jobs)
        self.state.update(phase=phase, done=0, total=len(jobs))

        def one(job):
            result = None if self.stop.is_set() else work(job)
            with self.lock:
                self.state["done"] += 1
            return result
        with ThreadPoolExecutor(workers) as pool:
            return list(pool.map(one, jobs))

    def note(self, code, level, **params):
        notes = self.store.data["notes"]
        last = max((n["id"] for n in notes), default=0)
        notes.insert(0, {"id": last + 1, "code": code, "level": level,
                         "params": params, "time": time.time(), "read": False})
        del notes[100:]

    def _run(self, net, settings):
        began = time.time()
        try:
            self._scan(net, settings, began)
            if self.stop.is_set():
                with self.store.lock:
                    self.note("stopped", "info")
        except Exception as error:  # keep the app alive and tell the user
            print("scan error:", repr(error), file=sys.stderr)
            with self.store.lock:
                self.note("failed", "high")
        finally:
            self.state = {"running": False, "phase": "", "done": 0, "total": 0}
            try:
                self.store.save()
            except OSError as error:
                print("could not save results:", error, file=sys.stderr)

    def _scan(self, net, settings, began):
        timeout = settings["timeout"] / 1000
        hosts = [str(h) for h in net.hosts()]
        alive = {}

        def find(ip):
            for port in PROBE:
                if self.stop.is_set():
                    return
                state, ms = probe(ip, port, timeout)
                if ms is not None:
                    alive[ip] = ms
                    return
        self._map("discover", hosts, find)
        macs = arp_table()
        members = set(hosts)
        for ip in macs:  # answered on the cable, but ignored every port
            if ip in members:
                alive.setdefault(ip, None)
        me = local_ip()
        if me in members:
            alive.setdefault(me, None)
        if self.stop.is_set():
            return

        ips = sorted(alive, key=ipaddress.ip_address)
        ports = PROFILES[settings["profile"]]
        jobs = [(ip, port) for ip in ips for port in ports]
        states = self._map("ports", jobs, lambda j: probe(j[0], j[1], timeout)[0])
        if self.stop.is_set():
            return
        opened = {ip: [] for ip in ips}
        totals = {"open": 0, "closed": 0, "filtered": 0}
        for (ip, port), state in zip(jobs, states):
            totals[state] += 1
            if state == "open":
                opened[ip].append(port)

        onvif = onvif_hosts(me)
        old = {d["ip"]: d for d in self.store.data["devices"]}
        known = set(self.store.data["known"])

        def identify(ip):
            mac = macs.get(ip, "")
            vendor = VENDORS.get(mac[:8], "")
            ports = set(opened[ip])
            camera = camera_evidence(ip, ports, vendor, onvif)
            before = old.get(ip, {})
            same = before.get("mac", "") == mac
            now = time.time()
            return {"ip": ip, "mac": mac, "vendor": vendor, "hostname": hostname(ip),
                    "type": device_type(ip, ports, camera, vendor, net),
                    "ports": [{"port": p, "service": SERVICES[p]} for p in sorted(ports)],
                    "camera": camera, "known": (mac or ip) in known,
                    "rtt": None if alive[ip] is None else round(alive[ip], 1),
                    "first": before.get("first", now) if same else now, "last": now,
                    "fresh": not before or not same}
        devices = self._map("identify", ips, identify, 16)
        if self.stop.is_set():
            return
        findings, score = assess(devices)
        with self.store.lock:
            data = self.store.data
            for d in devices:
                if d.pop("fresh") and not d["known"]:
                    self.note("newdevice", "info", ip=d["ip"])
                    if d["camera"]:
                        self.note("camera", "medium", ip=d["ip"])
                    for f in findings:
                        if f["ip"] == d["ip"] and f["severity"] == "high":
                            self.note("risk", "high", ip=d["ip"], port=f["port"])
            self.note("done", "info", n=len(devices))
            data.update(devices=devices, findings=findings, score=score, ports=totals,
                        range=str(net))
            data["history"].insert(0, {"time": began, "duration": round(time.time() - began, 1),
                                       "devices": len(devices), "open": totals["open"],
                                       "score": score})
            del data["history"][50:]

    def set_known(self, ip, value):
        with self.store.lock:
            data = self.store.data
            for d in data["devices"]:
                if d["ip"] == ip:
                    key = d["mac"] or d["ip"]
                    d["known"] = value
                    data["known"] = [k for k in data["known"] if k != key] + ([key] if value else [])
                    data["findings"], data["score"] = assess(data["devices"])
                    self.store.save()
