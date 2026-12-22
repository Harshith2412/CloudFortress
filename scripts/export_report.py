#!/usr/bin/env python3
"""Export reports/FINAL_ENGINEERING_REPORT.md to HTML (marked) and PDF (headless Chromium --print-to-pdf) if those tools exist."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REP = ROOT / "reports"
CHROME = os.environ.get("CHROME_PATH", "/opt/pw-browsers/chromium_headless_shell-1243/chrome-headless-shell-linux64/chrome-headless-shell")
CSS = ("body{font:14px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1d1d1b}"
       "table{border-collapse:collapse;font-size:12px}td,th{border:1px solid #ccc;padding:3px 6px;vertical-align:top}"
       "code{background:#f3f3f1;padding:0 3px}img{max-width:100%}blockquote{border-left:4px solid #c2771a;margin:0;padding-left:1rem;color:#444}")


def main() -> int:
    md = REP / "FINAL_ENGINEERING_REPORT.md"
    if not shutil.which("marked"):
        print("BLOCKED: marked not installed; HTML/PDF export skipped")
        return 2
    html = subprocess.run(["marked", "--gfm", "-i", str(md)], capture_output=True, text=True, check=True, timeout=60).stdout
    out = REP / "FINAL_ENGINEERING_REPORT.html"
    out.write_text(f"<!doctype html><meta charset='utf-8'><title>CloudFortress — Final Engineering Report</title><style>{CSS}</style>{html}")
    print(f"html: {out.relative_to(ROOT)}")
    if not Path(CHROME).exists():
        print("BLOCKED: no headless Chromium for PDF")
        return 0
    pdf = REP / "FINAL_ENGINEERING_REPORT.pdf"
    r = subprocess.run([CHROME, "--headless", "--no-sandbox", "--disable-gpu", "--allow-file-access-from-files", "--no-pdf-header-footer",
                        f"--print-to-pdf={pdf}", out.as_uri()], capture_output=True, text=True, timeout=120)
    ok = r.returncode == 0 and pdf.exists() and pdf.stat().st_size > 1000 and pdf.read_bytes()[:5] == b"%PDF-"
    print(f"pdf: {pdf.relative_to(ROOT) if ok else 'FAILED'} ({pdf.stat().st_size if pdf.exists() else 0} bytes)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
