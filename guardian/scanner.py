"""Device discovery with ordinary connections. Never signs in, never leaves private networks."""
import ipaddress
import re
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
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


def read_arp():
    """Hardware addresses the system knows, or None when it hides them, as Android does."""
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/net/arp", encoding="ascii") as f:
                # Linux still prints the address of a device that is gone, without the flag "complete".
                lines = "".join(x for x in f if re.search(r"\s0x[0-9a-f]*[2367abef]\s", x))
        else:
            lines = subprocess.run(["arp", "-a"], capture_output=True, timeout=30,
                                   **NO_WINDOW).stdout.decode("ascii", "replace")
    except (OSError, subprocess.SubprocessError):
        return None
    table = {}
    for line in lines.splitlines():
        ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        mac = re.search(r"\b([0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})\b", line, re.I)
        if ip and mac:
            value = ":".join(p.zfill(2) for p in re.split("[:-]", mac[1].upper()))
            if value not in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
                table[ip[1]] = value
    return table


def resolve_windows(ip):
    """Asks by ARP. Windows first discards what it remembered (ResolveIpNetEntry2)."""
    import ctypes
    helper, address = ctypes.windll.iphlpapi, socket.inet_aton(ip)
    row, index = ctypes.create_string_buffer(88), ctypes.c_ulong()
    if helper.GetBestInterface(ctypes.c_ulong(int.from_bytes(address, "little")), ctypes.byref(index)):
        return ""
    row[0:2] = (2).to_bytes(2, "little")
    row[4:8] = address
    row[28:32] = index.value.to_bytes(4, "little")
    result = helper.ResolveIpNetEntry2(row, None)
    raw, size = row[40:46], int.from_bytes(row[72:76], "little")
    if result == 5:  # access denied: the older function needs no special rights
        buffer, length = ctypes.create_string_buffer(8), ctypes.c_ulong(8)
        result = helper.SendARP(ctypes.c_ulong(int.from_bytes(address, "little")), 0, buffer, ctypes.byref(length))
        raw, size = buffer[:6], length.value
    if result or size != 6:
        return ""
    mac = ":".join(f"{b:02X}" for b in raw)
    return "" if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") else mac


def link_layer(ips, run, stopped):
    """Returns the addresses that answer ARP right now, or None when the system hides them.
    Linux tests a remembered address again when it is used: after about nine seconds,
    devices that are gone have lost their entry."""
    if sys.platform == "win32":
        macs = run("discover", ips, lambda ip: "" if stopped() else resolve_windows(ip), 128)
        return {ip: mac for ip, mac in zip(ips, macs) if mac}
    if read_arp() is None:
        return None

    def nudge(ip):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            try:
                s.sendto(b"\0", (ip, 9))
            except OSError:
                pass
    run("discover", ips, nudge, 64)
    for _ in range(19):
        if stopped():
            return {}
        time.sleep(0.5)
    table = read_arp() or {}
    return {ip: table[ip] for ip in ips if ip in table}


def this_computer():
    """Name, address and network of the computer the program runs on."""
    ip, net = local_ip(), None
    if ip:
        net = ipaddress.ip_network(ip + "/24", strict=False)
        try:  # the real size of the network, where the system tells it
            out = subprocess.run(["ip", "-o", "-4", "addr"], capture_output=True, timeout=5,
                                 **NO_WINDOW).stdout.decode("ascii", "replace")
            size = re.search(re.escape(ip) + r"/(\d+)", out)
            if size:
                net = ipaddress.ip_network(f"{ip}/{size[1]}", strict=False)
        except (OSError, subprocess.SubprocessError):
            pass
    return {"name": socket.gethostname(), "ip": ip or "", "net": net}


def parallel(phase, jobs, work, workers=128):
    with ThreadPoolExecutor(workers) as pool:
        return list(pool.map(work, jobs))


def locate(hosts, me, timeout, run, stopped):
    """Returns {address: hardware address} of the devices that answer right now.
    Every device on the same network must answer ARP, even behind a firewall. So old entries the
    system remembers, and routers or VPNs that answer for empty addresses, do not count."""
    found, near, far = {}, [], []
    direct = lambda ip: me["net"] is not None and ipaddress.ip_address(ip) in me["net"]
    for ip in hosts:
        if ip == me["ip"]:
            found[ip] = ""
        else:
            (near if direct(ip) else far).append(ip)
    if near:
        answers = link_layer(near, run, stopped)
        if answers is None:
            far += near
        else:
            found.update(answers)

    def find(ip):
        for port in PROBE:
            if stopped():
                return
            state, ms = probe(ip, port, timeout)
            # Behind a router, a refusal can come from the router itself. Only an open port is proof.
            if state == "open" or ms is not None and direct(ip):
                found[ip] = ""
                return
    if far:
        run("discover", far, find)
    return found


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


def ask(ip, port, query):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.9)
        try:
            s.connect((ip, port))
            s.send(query)
            return s.recv(4096)
        except OSError:
            return b""


def dns_name(msg, at):
    """Reads a possibly compressed name. Returns it with the position after it."""
    labels, end, jumps = [], None, 0
    while True:
        n = msg[at]
        if n == 0:
            return ".".join(labels), at + 1 if end is None else end
        if n >= 0xC0:
            jumps += 1
            if jumps > 20:
                raise ValueError
            end = at + 2 if end is None else end
            at = (n & 0x3F) << 8 | msg[at + 1]
        else:
            labels.append(msg[at + 1:at + 1 + n].decode("utf-8", "replace"))
            at += 1 + n


def parse_pointer(msg):
    try:
        at = 12
        for _ in range(int.from_bytes(msg[4:6], "big")):
            at = dns_name(msg, at)[1] + 4
        for _ in range(int.from_bytes(msg[6:8], "big")):
            at = dns_name(msg, at)[1]
            kind, size = int.from_bytes(msg[at:at + 2], "big"), int.from_bytes(msg[at + 8:at + 10], "big")
            at += 10
            if kind == 12:
                name = dns_name(msg, at)[0]
                return name[:-6] if name.endswith(".local") else name
            at += size
    except (IndexError, ValueError):
        pass
    return ""


def parse_netbios(msg):
    for i in range(msg[56] if len(msg) > 56 else 0):
        entry = msg[57 + i * 18:75 + i * 18]
        if len(entry) == 18 and entry[15] == 0 and not entry[16] & 0x80:  # not the workgroup
            return entry[:15].decode("ascii", "replace").strip()
    return ""


def hostname(ip):
    """Asks the router first, then the device itself: mDNS (Apple, Linux) and NetBIOS (Windows)."""
    try:
        name = socket.gethostbyaddr(ip)[0]
        if name != ip:
            return name
    except OSError:
        pass
    head = b"\0\1\0\0\0\1\0\0\0\0\0\0"
    labels = ip.split(".")[::-1] + ["in-addr", "arpa"]
    query = head + b"".join(bytes([len(x)]) + x.encode() for x in labels) + b"\0\0\x0c\0\1"
    return (parse_pointer(ask(ip, 5353, query))
            or parse_netbios(ask(ip, 137, head + b"\x20CK" + b"A" * 30 + b"\0\0\x21\0\1")))


CHECK_EVERY = 30  # seconds between two background checks
KEEP_OFFLINE = 7 * 24 * 3600  # seconds a device stays listed after it was last seen


class Scanner:
    def __init__(self, store):
        self.store = store
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.state = {"running": False, "phase": "", "done": 0, "total": 0}
        self.round = 0  # grows with every scan, so an older background check never overwrites it
        self.misses = {}  # unanswered background checks in a row
        self.checked = 0

    def start(self):
        settings = dict(self.store.settings)
        with self.lock:
            if self.state["running"]:
                raise AppError("running")
            net = parse_range(settings["range"])
            self.stop.clear()
            self.round += 1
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
        return parallel(phase, jobs, one, workers)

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

    def _inspect(self, found, me, settings, run, stopped):
        """Checks the ports of the given devices and identifies them."""
        ips, ports = sorted(found, key=ipaddress.ip_address), PROFILES[settings["profile"]]
        timeout, jobs = settings["timeout"] / 1000, [(ip, port) for ip in ips for port in ports]
        results = dict(zip(jobs, run("ports", jobs, lambda j: probe(j[0], j[1], timeout))))
        totals = {"open": 0, "closed": 0, "filtered": 0}
        if stopped():
            return [], totals
        shared = Counter(found.values())
        opened = {ip: {p for p in ports if results[ip, p][0] == "open"} for ip in ips}
        # One hardware address that answers for many addresses without any service is a proxy, not devices.
        ips = [ip for ip in ips if opened[ip] or not found[ip] or shared[found[ip]] <= 8]
        onvif = onvif_hosts(me["ip"])

        def identify(ip):
            own, mac, now = ip == me["ip"], found[ip], time.time()
            vendor = VENDORS.get(mac[:8], "")
            camera = None if own else camera_evidence(ip, opened[ip], vendor, onvif)
            times = [results[ip, p][1] for p in ports if results[ip, p][1] is not None]
            return {"ip": ip, "mac": mac, "vendor": vendor,
                    "hostname": me["name"] if own else hostname(ip),
                    "type": "computer" if own else device_type(ip, opened[ip], camera, vendor, None),
                    "ports": [{"port": p, "service": SERVICES[p]} for p in sorted(opened[ip])],
                    "camera": camera, "rtt": round(min(times), 1) if times else None,
                    "first": now, "last": now, "online": True, "self": own}
        devices = run("identify", ips, identify, 16)
        for ip in ips:
            for p in ports:
                totals[results[ip, p][0]] += 1
        return devices, totals

    def _merge(self, fresh):
        """Puts inspected devices into the list and announces those never seen before. A device keeps
        its history when its address changes, because the hardware address stays the same."""
        data, added, shared = self.store.data, [], Counter(d["mac"] for d in fresh)
        for d in fresh:
            def same(old):
                return (bool(d["mac"]) and old["mac"] == d["mac"] and shared[d["mac"]] == 1
                        or old["ip"] == d["ip"] and (old["mac"] == d["mac"] or d["self"]))
            before = [old for old in data["devices"] if same(old)]
            d["first"] = min([d["first"]] + [old["first"] for old in before])
            d["known"] = d["self"] or (d["mac"] or d["ip"]) in data["known"]
            data["devices"] = [old for old in data["devices"] if old["ip"] != d["ip"] and not same(old)] + [d]
            if not before and not d["known"]:
                added.append(d)
        data["devices"].sort(key=lambda d: ipaddress.ip_address(d["ip"]))
        data["findings"], data["score"] = assess(data["devices"])
        for d in added:
            self.note("newdevice", "info", ip=d["ip"])
            if d["camera"]:
                self.note("camera", "medium", ip=d["ip"])
            for f in data["findings"]:
                if f["ip"] == d["ip"] and f["severity"] == "high":
                    self.note("risk", "high", ip=d["ip"], port=f["port"])

    def _scan(self, net, settings, began):
        me, stopped = this_computer(), self.stop.is_set
        found = locate([str(h) for h in net.hosts()], me, settings["timeout"] / 1000, self._map, stopped)
        if stopped():
            return
        devices, totals = self._inspect(found, me, settings, self._map, stopped)
        if stopped():
            return
        with self.store.lock:
            data = self.store.data
            # Devices that did not answer stay listed as not connected, but not forever.
            data["devices"] = [{**d, "online": False} for d in data["devices"]
                               if ipaddress.ip_address(d["ip"]) in net and time.time() - d["last"] < KEEP_OFFLINE
                               and (not d["self"] or d["ip"] == me["ip"])]
            self.misses, self.checked = {}, time.time()
            self._merge(devices)
            self.note("done", "info", n=len(devices))
            data.update(ports=totals, range=str(net))
            data["history"].insert(0, {"time": began, "duration": round(time.time() - began, 1),
                                       "devices": len(devices), "open": totals["open"],
                                       "score": data["score"]})
            del data["history"][50:]

    def watch(self, active):
        """Checks again and again which devices are still connected, while the app is open."""
        # Results of an earlier day: one missing answer is enough.
        self.misses = {d["ip"]: 1 for d in self.store.data["devices"]}
        turn = 0
        while True:
            if active():
                try:
                    self.check(turn % 4 == 0)  # every fourth time it also looks for new devices
                except Exception as error:
                    print("check error:", repr(error), file=sys.stderr)
            turn += 1
            time.sleep(CHECK_EVERY)

    def check(self, wide):
        with self.store.lock:
            data, settings, turn = self.store.data, dict(self.store.settings), self.round
            known = {d["ip"]: dict(d) for d in data["devices"]}
            if (self.state["running"] or data["score"] is None or settings["demo"]
                    or not settings["watch"] or not settings["consent"]):
                return
            targets = set(known)
            if wide and data["range"]:
                targets |= {str(h) for h in ipaddress.ip_network(data["range"]).hosts()}
        stopped = lambda: self.round != turn
        me = this_computer()
        seen = locate(sorted(targets, key=ipaddress.ip_address), me, settings["timeout"] / 1000,
                      parallel, stopped) if me["ip"] else {}
        # An address that now belongs to other hardware is a different device.
        fresh = {ip: mac for ip, mac in seen.items() if ip not in known
                 or known[ip]["mac"] != mac and ip != me["ip"] or known[ip]["self"] != (ip == me["ip"])}
        devices, totals = self._inspect(fresh, me, settings, parallel, stopped) if fresh else ([], {})
        with self.store.lock:
            data = self.store.data
            if stopped() or data["score"] is None:  # a scan or a reset came first
                return
            data["devices"] = [d for d in data["devices"] if not d["self"] or d["ip"] == me["ip"] or not me["ip"]]
            for d in data["devices"]:
                if d["ip"] in seen:
                    d["online"], d["last"], self.misses[d["ip"]] = True, time.time(), 0
                else:
                    self.misses[d["ip"]] = self.misses.get(d["ip"], 0) + 1
                    if self.misses[d["ip"]] >= 2:  # phones sometimes sleep through one check
                        d["online"] = False
            for k, n in totals.items():
                data["ports"][k] += n
            self.checked = time.time()
            self._merge(devices)
            self.store.save()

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
