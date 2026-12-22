"""Render locally. Only normalized findings are written to disk."""

import argparse
import json
from html import escape
from pathlib import Path

from reportlab.pdfgen.canvas import Canvas

from engine import replay

GUIDE = {
    "Identity": "Verify the session and credential change with the account owner.",
    "Permissions": "Compare effective grants and trust settings with the approved change.",
    "Logging": "Check delivery and identify any gap in log coverage.",
    "Monitoring": "Check detector status and confirm the change with the security team.",
}


def render(rows, out, label):
    out.mkdir(parents=True, exist_ok=True)
    (out / "findings.json").write_text(json.dumps(rows, indent=2) + "\n")
    pdf = Canvas(str(out / "incidents.pdf"), pagesize=(612, 792))
    pdf.setTitle("ThreatWatch | Incident review")
    summary = f"{len(rows)} findings   /   {sum(r['score'] >= 70 for r in rows)} at alert threshold"
    html = [
        '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>ThreatWatch</title><style>body{font:17px/1.55 system-ui;color:#132945;background:#eff5fa;max-width:820px;margin:4% auto;padding:18px}article{background:white;padding:18px 24px;border-left:5px solid #14766f;margin:18px 0}small{overflow-wrap:anywhere}strong{color:#994018}h2{margin:6px 0}</style>',
        f"<h1>ThreatWatch / {escape(label)}</h1><p>{summary}</p>",
    ]

    def line(x, y, s, size=11, bold=False, color="#17334B"):
        pdf.setFillColor(color)
        pdf.setFont("Helvetica-Bold" if bold else "Helvetica", size)
        pdf.drawString(x, y, s)

    for i, r in enumerate(rows or [None]):
        if i % 4 == 0:
            if i:
                pdf.showPage()
            line(40, 738, "ThreatWatch", 26, True)
            line(40, 710, label + "    /    " + summary, 12)
            line(
                40,
                30,
                "Review signals against original CloudTrail records before taking action.",
                10,
            )
            line(540, 30, str(i // 4 + 1))
        if not r:
            break
        y = 662 - (i % 4) * 156
        heading = f"{r['severity'].upper()}  {r['score']}/100     |     {r['technique']}     |     {r['related']} related"
        meta = f"{r['time']}    {r['region']}    {r['service']} / {r['action']}"
        trace = r["actor"][:12] + "    /    " + r["key"].split("#")[1]
        guide = GUIDE[r["group"]]
        line(40, y, heading, 11, True, "#97410A" if r["score"] >= 70 else "#00675C")
        line(40, y - 24, r["title"], 16, True)
        line(40, y - 45, meta, 9)
        line(40, y - 64, "Actor / event     " + trace, 9)
        line(40, y - 91, guide, 11)
        pdf.line(40, y - 113, 572, y - 113)
        html.append(
            "<article>"
            + "".join(
                f"<{tag}>{escape(s)}</{tag}>"
                for tag, s in [
                    ("strong", heading),
                    ("h2", r["title"]),
                    ("div", meta),
                    ("small", "Actor / event  " + trace),
                    ("p", guide),
                ]
            )
            + "</article>"
        )
    pdf.save()
    (out / "incidents.html").write_text("\n".join(html), encoding="utf-8")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("input", type=Path, nargs="?")
    p.add_argument("--out", type=Path, default=Path("reports"))
    args = p.parse_args()
    path = args.input or Path(__file__).with_name("demo.json")
    data = json.loads(path.read_text())
    if isinstance(data, dict):
        data = data.get("Records", [data])
    if not isinstance(data, list):
        p.error("Expected an event, array or CloudTrail Records file")
    rows = replay(data)
    render(rows, args.out, "Offline replay" if args.input else "Fictional demo")
    print(f"{len(rows)} findings in {args.out}")
