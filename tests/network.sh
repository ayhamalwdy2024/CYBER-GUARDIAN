#!/bin/bash
# Checks discovery on a virtual network: only devices that answer may appear, and one that leaves
# must become "not connected". Usage: sudo bash tests/network.sh <command that starts the app>
set -e
for n in lab router phone; do ip netns del $n 2>/dev/null || true; done
ip netns add lab
ip -n lab link set lo up
ip -n lab link add br0 type bridge
ip -n lab link set br0 up
ip -n lab addr add 192.168.50.10/24 dev br0
ip -n lab route add default via 192.168.50.1
for d in router:1 phone:20; do
  n=${d%:*}
  ip netns add $n
  ip link add v$n netns lab type veth peer name eth0 netns $n
  ip -n lab link set v$n master br0 up
  ip -n $n link set eth0 up
  ip -n $n addr add 192.168.50.${d#*:}/24 dev eth0
done
# The phone ignores every port, like a phone with a firewall. The entry for .77 is a leftover of a device long gone.
ip netns exec phone iptables -A INPUT -p tcp -j DROP
ip -n lab neigh add 192.168.50.77 lladdr aa:bb:cc:00:00:77 dev br0 nud stale
export CYBER_GUARDIAN_HOME=$(mktemp -d)
ip netns exec lab "$@" &
trap 'kill %1' EXIT
sleep 3
ip netns exec lab python3 - <<'PY'
import json, re, subprocess, time, urllib.request
URL = "http://127.0.0.1:8787"
token = re.search(r'data-token="([^"]+)"', urllib.request.urlopen(URL).read().decode())[1]
def call(name, body=None):
    data = None if body is None else json.dumps(body).encode()
    return json.load(urllib.request.urlopen(urllib.request.Request(f"{URL}/api/{name}", data, {"X-Token": token})))
def show(s):
    for d in s["devices"]:
        print(" ", d["ip"], d["mac"], d["hostname"], "online" if d["online"] else "offline", "this device" if d["self"] else "")
    return {d["ip"]: d["online"] for d in s["devices"]}
call("settings", {"consent": True})
call("scan", {})
while call("state")["scan"]["running"]:
    time.sleep(.5)
print("after the scan"); got = show(call("state"))
assert got == {"192.168.50.1": True, "192.168.50.10": True, "192.168.50.20": True}, got
subprocess.run("ip link set vphone down", shell=True, check=True)
start = time.time()
while call("state")["devices"][2]["online"]:
    assert time.time() - start < 150, "the phone still counts as connected"
    time.sleep(2)
print(f"the phone left: noticed after {time.time() - start:.0f} s"); show(call("state"))
subprocess.run("ip link set vphone up", shell=True, check=True)
start = time.time()
while not call("state")["devices"][2]["online"]:
    assert time.time() - start < 90, "the phone did not come back"
    time.sleep(2)
print(f"the phone came back: noticed after {time.time() - start:.0f} s")
PY
