"""Opens every screen in every language and three sizes (needs Playwright and Chrome).
Usage: python3 tests/check_screens.py http://127.0.0.1:8787 [screenshot folder]"""
import json
import re
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
LOC = {c: json.loads((ROOT / "locales" / f"{c}.json").read_text("utf-8")) for c in ("en", "ar", "de")}
ROUTES = "dashboard devices cameras monitor security alerts reports settings help about".split()
# Names and technical terms that stay in Latin letters inside Arabic text.
TECH = set("""CYBER GUARDIAN EN DE English Deutsch IP MAC RTSP ONVIF Telnet SSH FTP SFTP SMB VNC VPN RDP ADB MQTT HTTP HTTPS
DNS IPP JetDirect UPnP Hikvision Raspberry Pi PDF CSV JSON Excel LibreOffice ZIP Python python org start bat Ctrl C Windows
Linux Kali macOS Termux Android Ayham Alwdy ayhamalwdy online DejaVu Sans python3 app py pkg install http CyberGuardian exe cyber guardian""".split())
NODES = """root => { const out = []; const w = document.createTreeWalker(document.querySelector(root), NodeFilter.SHOW_TEXT);
 while (w.nextNode()) { const s = w.currentNode.textContent.trim(); if (s && !w.currentNode.parentElement.closest('textarea,style,script')) out.push(s); }
 document.querySelectorAll(root + ' [aria-label],' + root + ' [placeholder],' + root + ' [title]').forEach(e => ['aria-label','placeholder','title'].forEach(a => e.getAttribute(a) && out.push(e.getAttribute(a))));
 return out; }"""
LAYOUT = """() => { const bad = []; const w = innerWidth;
 if (document.documentElement.scrollWidth > w) bad.push('page wider than window');
 document.querySelectorAll('button,a,td,b,strong,h1,h2,span,.axis text').forEach(e => { const r = e.getBoundingClientRect();
  if (!r.width || e.closest('.skip')) return; if (r.left < -1 || r.right > w + 1) bad.push('outside: ' + e.textContent.slice(0, 30));
  if (e.scrollWidth > e.clientWidth + 2 && e.clientWidth && getComputedStyle(e).display !== 'inline') bad.push('clipped: ' + e.textContent.slice(0, 30)); });
 document.querySelectorAll('#chart svg text').forEach(e => { const r = e.getBoundingClientRect(), o = e.ownerSVGElement.getBoundingClientRect();
  if (r.left < o.left - 1 || r.right > o.right + 1) bad.push('chart label cut: ' + e.textContent); });
 return bad; }"""


def main(url, shots):
    problems, checked = [], 0
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome")
        for w, h in ((1500, 900), (1280, 860), (390, 800)):
            page = b.new_page(viewport={"width": w, "height": h})
            page.on("pageerror", lambda e: problems.append(f"script error: {e}"))
            page.on("console", lambda m: problems.append(f"console: {m.text}") if m.type == "error" and "ERR_" not in m.text else None)
            page.goto(url)
            page.wait_for_selector("#view")
            for lang in LOC:
                page.click(f"#lang-{lang}")
                others = {v for c in LOC if c != lang for k, v in LOC[c].items()} - set(LOC[lang].values())

                def check(where, root="body"):
                    nonlocal checked
                    checked += 1
                    tag = f"{lang} {w} {where}"
                    for s in page.evaluate(NODES, root):
                        if s in others or re.fullmatch(r"[a-z]+\.[a-z.]+", s) and s != "ayhamalwdy.online" and "." in s and s not in ("router.home",):
                            problems.append(f"{tag}: mixed language: {s}")
                        if "{" in s:
                            problems.append(f"{tag}: unfilled: {s}")
                        if lang == "ar" and re.search("[\u0600-\u06ff]", s):
                            left = set(re.findall(r"[A-Za-z]\w+", s)) - TECH
                            if left:
                                problems.append(f"{tag}: Latin words: {left}")
                    problems.extend(f"{tag}: {x}" for x in page.evaluate(LAYOUT))
                    if shots:
                        page.screenshot(path=f"{shots}/{lang}-{w}-{where}.png", full_page=root == "body")
                want = "rtl" if lang == "ar" else "ltr"
                if page.evaluate("[document.documentElement.lang, document.documentElement.dir].join()") != f"{lang},{want}":
                    problems.append(f"{lang}: wrong direction")
                for route in ROUTES:
                    page.evaluate("r => { location.hash = r }", route)
                    page.wait_for_selector(f'nav a[href="#{route}"][aria-current]', state="attached")
                    page.wait_for_timeout(80)
                    check(route)
                page.evaluate("location.hash = 'security'")
                page.click(".finding .btn")
                check("device", "#dialog")
                page.click("#dialog [data-act=close]")
                page.evaluate("location.hash = 'settings'")
                page.click("[data-act=askclear]")
                check("confirm", "#dialog")
                page.click("#dialog [data-act=close]")
                page.evaluate("location.hash = 'reports'")
                for kind in ("pdf", "csv", "json"):
                    page.click(f"[data-act=preview][data-kind={kind}]")
                    check(f"preview-{kind}", "#dialog")
                    page.click("#dialog [data-act=close]")
                for key in [k for k in LOC["en"] if k.startswith("err.")]:
                    page.evaluate("k => toast(k, {example: '192.168.1.0/24', max: 1024}, true)", key)
                    check("error", "#toast")
            page.close()
        b.close()
    print(f"{checked} screens checked, {len(problems)} problems")
    for x in dict.fromkeys(problems):
        print(" -", x)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None))
