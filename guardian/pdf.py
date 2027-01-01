"""PDF export through an installed browser, which shapes and orders Arabic correctly."""
import base64
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .errors import AppError

FONTS = Path(__file__).resolve().parent.parent / "web" / "fonts"
NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
         "microsoft-edge", "msedge", "chrome", "brave-browser")


def browser():
    for name in NAMES:
        if shutil.which(name):
            return shutil.which(name)
    paths = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
             "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
    for root in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        base = os.environ.get(root)
        if base:
            paths += [os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"),
                      os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe")]
    return next((p for p in paths if os.path.exists(p)), None)


def embed_fonts(html):
    """Puts the font inside the page, so the PDF looks the same on every system."""
    for name in ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf"):
        data = base64.b64encode((FONTS / name).read_bytes()).decode()
        html = html.replace(f"fonts/{name}", f"data:font/ttf;base64,{data}")
    return html


def render(html):
    exe = browser()
    if not exe:
        raise AppError("pdf")
    options = {"ignore_cleanup_errors": True} if sys.version_info >= (3, 10) else {}
    with tempfile.TemporaryDirectory(**options) as folder:
        page, out = Path(folder, "report.html"), Path(folder, "report.pdf")
        page.write_text(embed_fonts(html), encoding="utf-8")
        args = [exe, "--headless=new", "--disable-gpu", "--no-first-run",
                "--no-pdf-header-footer", f"--user-data-dir={Path(folder, 'profile')}",
                f"--print-to-pdf={out}", page.as_uri()]
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            args.insert(1, "--no-sandbox")  # Chrome refuses to start as root otherwise
        try:
            subprocess.run(args, capture_output=True, timeout=60)
            return out.read_bytes()
        except (OSError, subprocess.SubprocessError):
            raise AppError("pdf") from None
