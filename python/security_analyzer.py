#!/usr/bin/env python3
# =============================================================================
# Fil:        security_analyzer.py
# Syfte:      Analysera säkerhetsloggar, detektera anomalier och generera rapport
# Språk:      Python 3.8+
# Krav:       Inga externa beroenden (standardbibliotek + Tkinter)
# Användning: python3 security_analyzer.py [--cli] [loggfil]
# =============================================================================

import argparse
import html
import logging
import re
import secrets
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Tuple

# --- Konstanter -------------------------------------------------------------
DEFAULT_WINDOW_MINUTES = 5
BURST_THRESHOLD = 10
TOP_IP_COUNT = 5

IP_PATTERN = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
TIMESTAMP_PATTERN = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
FAILED_LOGIN_PATTERNS = (
    "Failed password",
    "Invalid user",
    "authentication failure",
    "Login failed",
)


# --- Loggning ---------------------------------------------------------------
def setup_logging(log_file: Path) -> None:
    """Konfigurera logging till både fil och terminal."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler(log_file, encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )


# --- Parsning ---------------------------------------------------------------
def parse_timestamp(line: str) -> datetime | None:
    """Extrahera tidsstämpel från en loggrad om möjligt."""
    match = TIMESTAMP_PATTERN.search(line)
    if not match:
        return None
    ts_str = match.group(1)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts_str, fmt)
        except ValueError:
            continue
    return None


def is_failed_login(line: str) -> bool:
    """Kontrollera om raden indikerar misslyckad inloggning."""
    return any(pattern in line for pattern in FAILED_LOGIN_PATTERNS)


# --- Analys -----------------------------------------------------------------
def detect_bursts(
    events: List[Tuple[datetime, str]],
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    threshold: int = BURST_THRESHOLD,
) -> List[Dict]:
    """Identifiera IP med koncentrerade misslyckade inloggningar i tidsfönster."""
    buckets: Dict[Tuple[datetime, str], List[datetime]] = defaultdict(list)

    for ts, ip in events:
        bucket_start = ts.replace(second=0, microsecond=0) - timedelta(
            minutes=ts.minute % window_minutes
        )
        buckets[(bucket_start, ip)].append(ts)

    bursts = []
    for (bucket_start, ip), timestamps in buckets.items():
        if len(timestamps) >= threshold:
            bursts.append(
                {
                    "ip": ip,
                    "window_start": bucket_start.isoformat(),
                    "count": len(timestamps),
                }
            )
    return sorted(bursts, key=lambda b: b["count"], reverse=True)


def analyze_log(log_path: Path) -> Dict:
    """Läs loggfil och sammanställ statistik."""
    if not log_path.is_file():
        raise FileNotFoundError(f"Loggfil saknas: {log_path}")

    failed_count = 0
    ip_counter = Counter()
    events: List[Tuple[datetime, str]] = []
    total_lines = 0

    with log_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total_lines += 1
            if not is_failed_login(line):
                continue

            failed_count += 1
            ip_match = IP_PATTERN.search(line)
            ip = ip_match.group(0) if ip_match else "unknown"
            ip_counter[ip] += 1

            ts = parse_timestamp(line)
            if ts:
                events.append((ts, ip))

    bursts = detect_bursts(events)

    return {
        "total_lines": total_lines,
        "failed_logins": failed_count,
        "top_ips": ip_counter.most_common(TOP_IP_COUNT),
        "unique_ips": len(ip_counter),
        "bursts": bursts,
        "events_count": len(events),
    }


# --- Rapportgenerering ------------------------------------------------------
def risk_level_from_stats(stats: Dict) -> str:
    """Beräkna risknivå utifrån statistik."""
    if stats["bursts"]:
        return "HÖG"
    if stats["failed_logins"] > 50:
        return "MEDEL"
    return "LÅG"


def recommended_actions(stats: Dict) -> List[str]:
    """Generera rekommenderade åtgärder utifrån analysresultat."""
    actions: List[str] = []

    if stats["bursts"]:
        for b in stats["bursts"]:
            actions.append(
                f"Blockera IP {b['ip']} i brandvägg – {b['count']} misslyckade "
                f"inloggningar inom {DEFAULT_WINDOW_MINUTES} min"
            )
        actions.append("Aktivera kontolåsning efter upprepade misslyckade inloggningar")
        actions.append("Granska berörda konton för obehörig åtkomst")

    if stats["failed_logins"] > 50:
        actions.append("Utred ökad mängd misslyckade inloggningar – möjlig brute force")
    elif stats["failed_logins"] > 10:
        actions.append("Övervaka misslyckade inloggningar – överskrider normalnivå")

    if stats["unique_ips"] > 20:
        actions.append("Analysera spridning av käll-IP:er – möjlig distribuerad attack")

    if not actions:
        actions.append("Inga akuta åtgärder krävs – fortsätt kontinuerlig övervakning")

    return actions


def generate_text_report(stats: Dict, output: Path) -> None:
    """Skriv en textrapport."""
    lines = [
        "=== SÄKERHETSRAPPORT ===",
        f"Genererad: {datetime.now().isoformat(timespec='seconds')}",
        f"Rapport-ID: {secrets.token_hex(8)}",
        f"Totalt antal loggrader: {stats['total_lines']}",
        f"Misslyckade inloggningar: {stats['failed_logins']}",
        f"Unika IP-adresser: {stats['unique_ips']}",
        f"Risknivå: {risk_level_from_stats(stats)}",
        "",
        "Topp-5 IP-adresser:",
    ]
    for ip, count in stats["top_ips"]:
        lines.append(f"  {ip}: {count} försök")

    if stats["bursts"]:
        lines.append("")
        lines.append("Identifierade burst-mönster (möjlig brute force):")
        for b in stats["bursts"]:
            lines.append(
                f"  {b['ip']} – {b['count']} försök inom "
                f"{DEFAULT_WINDOW_MINUTES} min (start {b['window_start']})"
            )
    else:
        lines.append("")
        lines.append("Inga burst-mönster identifierade.")

    lines.append("")
    lines.append("Rekommenderade åtgärder:")
    for action in recommended_actions(stats):
        lines.append(f"  - {action}")

    output.write_text("\n".join(lines), encoding="utf-8-sig")
    logging.info("Textrapport skriven till %s", output)


def generate_html_report(stats: Dict, output: Path) -> None:
    """Generera en HTML-rapport med tabeller och risknivå."""
    def esc(value) -> str:
        return html.escape(str(value))

    top_rows = "".join(
        f"<tr><td>{esc(ip)}</td><td>{esc(count)}</td></tr>"
        for ip, count in stats["top_ips"]
    )

    burst_rows = "".join(
        f"<tr><td>{esc(b['ip'])}</td><td>{esc(b['count'])}</td>"
        f"<td>{esc(b['window_start'])}</td></tr>"
        for b in stats["bursts"]
    ) or "<tr><td colspan='3'>Inga burst-mönster identifierade</td></tr>"

    actions_rows = "".join(
        f"<li>{esc(action)}</li>" for action in recommended_actions(stats)
    )

    risk_level = risk_level_from_stats(stats)
    risk_color = {"HÖG": "#c0392b", "MEDEL": "#e67e22", "LÅG": "#27ae60"}[risk_level]

    html_content = f"""<!DOCTYPE html>
<html lang="sv">
<head>
<meta charset="utf-8">
<title>Säkerhetsrapport</title>
<style>
  body {{ font-family: Arial, sans-serif; margin: 2em; color: #222; }}
  h1 {{ color: #2c3e50; }}
  .risk {{ display: inline-block; padding: 4px 12px; border-radius: 4px;
           color: #fff; background: {risk_color}; font-weight: bold; }}
  table {{ border-collapse: collapse; margin-top: 1em; }}
  th, td {{ border: 1px solid #ccc; padding: 6px 10px; text-align: center; }}
  th {{ background: #f4f4f4; }}
  .meta {{ color: #666; font-size: 0.9em; }}
</style>
</head>
<body>
<h1>Säkerhetsrapport</h1>
<p class="meta">Genererad: {esc(datetime.now().isoformat(timespec='seconds'))}
 | Rapport-ID: {esc(secrets.token_hex(8))}</p>
<p>Risknivå: <span class="risk">{risk_level}</span></p>

<h2>Sammanfattning</h2>
<table>
  <tr><th>Mått</th><th>Värde</th></tr>
  <tr><td>Totalt antal loggrader</td><td>{esc(stats['total_lines'])}</td></tr>
  <tr><td>Misslyckade inloggningar</td><td>{esc(stats['failed_logins'])}</td></tr>
  <tr><td>Unika IP-adresser</td><td>{esc(stats['unique_ips'])}</td></tr>
</table>

<h2>Topp-{TOP_IP_COUNT} IP-adresser</h2>
<table>
  <tr><th>IP-adress</th><th>Antal försök</th></tr>
  {top_rows}
</table>

<h2>Burst-mönster (misstänkt brute force)</h2>
<table>
  <tr><th>IP-adress</th><th>Antal försök</th><th>Tidsfönster start</th></tr>
  {burst_rows}
</table>

<h2>Rekommenderade åtgärder</h2>
<ul>
  {actions_rows}
</ul>
</body>
</html>
"""
    output.write_text(html_content, encoding="utf-8")
    logging.info("HTML-rapport skriven till %s", output)


def generate_pdf_report(stats: Dict, output: Path) -> None:
    """Generera en professionell PDF-rapport med centrerade tabeller och svenska tecken."""
    risk = risk_level_from_stats(stats)
    risk_colors = {
        "HÖG": (0.75, 0.22, 0.17),
        "MEDEL": (0.90, 0.49, 0.13),
        "LÅG": (0.15, 0.68, 0.38),
    }
    r_col = risk_colors.get(risk, (0.2, 0.2, 0.2))

    def esc(s: str) -> str:
        return str(s).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    def centered_text(x_left: float, x_right: float, y: float, text: str, size: int = 10) -> str:
        center = (x_left + x_right) / 2
        width = len(text) * size * 0.5
        x = center - width / 2
        return f"BT /F1 {size} Tf {x:.1f} {y} Td ({esc(text)}) Tj ET"

    c = []

    # Header-band
    c.append("0.10 0.14 0.20 rg")
    c.append("0 792 595 50 re f")
    c.append("1 1 1 rg")
    c.append("BT /F1 20 Tf 40 812 Td (Säkerhetsrapport) Tj ET")
    c.append("BT /F1 10 Tf 40 795 Td (Automatiserad logganalys och riskbedömning) Tj ET")

    # Metadata & Risk badge
    c.append("0.2 0.2 0.2 rg")
    c.append(f"BT /F1 10 Tf 40 760 Td (Genererad: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}) Tj ET")
    c.append(f"BT /F1 10 Tf 40 745 Td (Rapport-ID: {secrets.token_hex(8)}) Tj ET")

    c.append(f"{r_col[0]} {r_col[1]} {r_col[2]} rg")
    c.append("430 745 120 25 re f")
    c.append("1 1 1 rg")
    c.append(centered_text(430, 550, 753, f"RISKNIVÅ: {risk}", 12))

    # KPI-kort
    c.append("0.94 0.95 0.97 rg")
    c.append("40 670 160 55 re f")
    c.append("200 670 160 55 re f")
    c.append("360 670 160 55 re f")

    c.append("0.4 0.4 0.4 rg")
    c.append(centered_text(40, 200, 710, "Totalt loggrader", 9))
    c.append(centered_text(200, 360, 710, "Misslyckade inloggningar", 9))
    c.append(centered_text(360, 520, 710, "Unika IP-adresser", 9))

    c.append("0.1 0.1 0.1 rg")
    c.append(centered_text(40, 200, 680, str(stats["total_lines"]), 18))
    c.append(centered_text(200, 360, 680, str(stats["failed_logins"]), 18))
    c.append(centered_text(360, 520, 680, str(stats["unique_ips"]), 18))

    # Topp-5 IP
    y = 630
    c.append("0.10 0.14 0.20 rg")
    c.append(f"BT /F1 14 Tf 40 {y} Td (Topp-5 IP-adresser) Tj ET")
    y -= 20

    col1_l, col1_r = 40, 300
    col2_l, col2_r = 300, 555

    c.append("0.85 0.88 0.92 rg")
    c.append(f"40 {y-15} 515 20 re f")
    c.append("0.1 0.1 0.1 rg")
    c.append(centered_text(col1_l, col1_r, y-10, "IP-adress"))
    c.append(centered_text(col2_l, col2_r, y-10, "Antal försök"))
    y -= 20

    for i, (ip, count) in enumerate(stats["top_ips"]):
        if i % 2 == 0:
            c.append("0.97 0.97 0.97 rg")
            c.append(f"40 {y-15} 515 20 re f")
        c.append("0.1 0.1 0.1 rg")
        c.append(centered_text(col1_l, col1_r, y-10, ip))
        c.append(centered_text(col2_l, col2_r, y-10, str(count)))
        y -= 20

    # Burst
    y -= 20
    c.append("0.10 0.14 0.20 rg")
    c.append(f"BT /F1 14 Tf 40 {y} Td (Burst-mönster / Misstänkt brute force) Tj ET")
    y -= 20

    bcol1_l, bcol1_r = 40, 200
    bcol2_l, bcol2_r = 200, 300
    bcol3_l, bcol3_r = 300, 555

    if stats["bursts"]:
        c.append("0.85 0.88 0.92 rg")
        c.append(f"40 {y-15} 515 20 re f")
        c.append("0.1 0.1 0.1 rg")
        c.append(centered_text(bcol1_l, bcol1_r, y-10, "IP-adress"))
        c.append(centered_text(bcol2_l, bcol2_r, y-10, "Antal"))
        c.append(centered_text(bcol3_l, bcol3_r, y-10, "Tidsfönster start"))
        y -= 20

        for i, b in enumerate(stats["bursts"]):
            if i % 2 == 0:
                c.append("0.97 0.97 0.97 rg")
                c.append(f"40 {y-15} 515 20 re f")
            c.append("0.75 0.22 0.17 rg")
            c.append(centered_text(bcol1_l, bcol1_r, y-10, b["ip"]))
            c.append(centered_text(bcol2_l, bcol2_r, y-10, str(b["count"])))
            c.append("0.1 0.1 0.1 rg")
            c.append(centered_text(bcol3_l, bcol3_r, y-10, b["window_start"]))
            y -= 20
    else:
        c.append("0.1 0.1 0.1 rg")
        c.append(f"BT /F1 10 Tf 40 {y} Td (Inga burst-mönster identifierade.) Tj ET")
        y -= 20

    # --- Rekommenderade åtgärder ---
    y -= 20
    c.append("0.10 0.14 0.20 rg")
    c.append(f"BT /F1 14 Tf 40 {y} Td (Rekommenderade åtgärder) Tj ET")
    y -= 20

    for action in recommended_actions(stats):
        words = action.split()
        line = ""
        for w in words:
            if len(line) + len(w) + 1 > 80:
                if line:
                    c.append("0.1 0.1 0.1 rg")
                    c.append(f"BT /F1 10 Tf 50 {y} Td ({esc(line)}) Tj ET")
                    y -= 14
                line = w
            else:
                line = f"{line} {w}".strip()
        if line:
            c.append("0.1 0.1 0.1 rg")
            c.append(f"BT /F1 10 Tf 50 {y} Td ({esc(line)}) Tj ET")
            y -= 14
        y -= 4

    # Sidfot
    c.append("0.5 0.5 0.5 rg")
    c.append("30 30 535 1 re f")
    c.append("BT /F1 8 Tf 40 15 Td (Genererad av security_analyzer.py – Endast för intern användning) Tj ET")
    c.append("BT /F1 8 Tf 480 15 Td (Sida 1 av 1) Tj ET")

    stream = "\n".join(c).encode("cp1252", errors="replace")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
        b"5 0 obj\n<< /Length " + str(len(stream)).encode() + b" >>\nstream\n"
        + stream + b"\nendstream\nendobj\n",
    ]

    pdf = b"%PDF-1.4\n"
    offsets = []
    for obj in objects:
        offsets.append(len(pdf))
        pdf += obj

    xref_pos = len(pdf)
    pdf += f"xref\n0 {len(objects) + 1}\n".encode()
    pdf += b"0000000000 65535 f \n"
    for off in offsets:
        pdf += f"{off:010d} 00000 n \n".encode()
    pdf += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n"
    ).encode()

    output.write_bytes(pdf)
    logging.info("PDF-rapport skriven till %s", output)


# --- Tkinter GUI (SOC-tema) -------------------------------------------------
def launch_gui(default_log: Path) -> None:
    """Starta ett mörkt, modernt Tkinter-gränssnitt för säkerhetsanalys."""
    BG = "#0f172a"
    CARD_BG = "#1e293b"
    TEXT = "#e2e8f0"
    MUTED = "#94a3b8"
    ACCENT = "#38bdf8"

    root = tk.Tk()
    root.title("Security Operations – Log Analyzer")
    root.geometry("1000x700")
    root.minsize(900, 600)
    root.configure(bg=BG)

    style = ttk.Style(root)
    style.theme_use("clam")

    style.configure("TFrame", background=BG)
    style.configure("Card.TFrame", background=CARD_BG)
    style.configure("TLabel", background=BG, foreground=TEXT, font=("Segoe UI", 10))
    style.configure("Title.TLabel", background=BG, foreground=ACCENT, font=("Segoe UI", 16, "bold"))
    style.configure("KpiLabel.TLabel", background=CARD_BG, foreground=MUTED, font=("Segoe UI", 9))

    # Knappstilar
    style.configure("Run.TButton", background="#16a34a", foreground="#ffffff",
                    font=("Segoe UI", 11, "bold"), padding=(14, 8), borderwidth=0)
    style.map("Run.TButton", background=[("active", "#15803d")])

    style.configure("Export.TButton", background="#2563eb", foreground="#ffffff",
                    font=("Segoe UI", 11, "bold"), padding=(14, 8), borderwidth=0)
    style.map("Export.TButton", background=[("active", "#1d4ed8")])

    style.configure("Quit.TButton", background="#dc2626", foreground="#ffffff",
                    font=("Segoe UI", 11, "bold"), padding=(14, 8), borderwidth=0)
    style.map("Quit.TButton", background=[("active", "#b91c1c")])

    style.configure("Treeview", background=CARD_BG, fieldbackground=CARD_BG,
                    foreground=TEXT, rowheight=26, borderwidth=0)
    style.configure("Treeview.Heading", background="#334155", foreground=TEXT,
                    font=("Segoe UI", 10, "bold"))
    style.map("Treeview", background=[("selected", "#334155")])

    # 1. Header
    header = ttk.Frame(root, padding=(20, 12))
    header.pack(side="top", fill="x")
    ttk.Label(header, text="SECURITY OPERATIONS", style="Title.TLabel").pack(side="left")

    # 2. Filvalsrad
    file_frame = ttk.Frame(root, padding=(20, 5))
    file_frame.pack(side="top", fill="x")
    ttk.Label(file_frame, text="Loggfil:").pack(side="left")
    log_var = tk.StringVar(value=str(default_log))
    ttk.Entry(file_frame, textvariable=log_var, width=70).pack(side="left", padx=8)
    ttk.Button(
        file_frame,
        text="Bläddra",
        command=lambda: log_var.set(filedialog.askopenfilename(title="Välj loggfil") or log_var.get()),
    ).pack(side="left")

    # 3. Knapprad (packas bottom först)
    btn_frame = ttk.Frame(root, padding=(20, 12))
    btn_frame.pack(side="bottom", fill="x")

    # 4. KPI-kort
    kpi_frame = ttk.Frame(root, padding=(20, 8))
    kpi_frame.pack(side="top", fill="x")
    kpi_vars = {
        "failed": tk.StringVar(value="-"),
        "ips": tk.StringVar(value="-"),
        "bursts": tk.StringVar(value="-"),
        "risk": tk.StringVar(value="-"),
    }
    kpi_colors = {"failed": "#ef4444", "ips": ACCENT, "bursts": "#f59e0b", "risk": "#22c55e"}
    for label, key in [
        ("MISSLYCKADE INLOGGNINGAR", "failed"),
        ("UNIKA IP:ER", "ips"),
        ("BURST-MÖNSTER", "bursts"),
        ("RISKNIVÅ", "risk"),
    ]:
        card = ttk.Frame(kpi_frame, style="Card.TFrame", padding=10)
        card.pack(side="left", expand=True, fill="x", padx=5)
        ttk.Label(card, text=label, style="KpiLabel.TLabel").pack(anchor="w")
        tk.Label(card, textvariable=kpi_vars[key], bg=CARD_BG, fg=kpi_colors[key],
                 font=("Segoe UI", 20, "bold")).pack(anchor="w")

    # 5. Tabeller + körlogg
    top_frame = ttk.LabelFrame(root, text="Topp-5 IP-adresser", padding=6)
    top_frame.pack(side="top", fill="both", expand=True, padx=20, pady=4)
    top_tree = ttk.Treeview(top_frame, columns=("ip", "count"), show="headings", height=4)
    top_tree.heading("ip", text="IP-adress")
    top_tree.heading("count", text="Antal försök")
    top_tree.column("ip", width=400, anchor="center")
    top_tree.column("count", width=150, anchor="center")
    top_tree.pack(fill="both", expand=True)

    burst_frame = ttk.LabelFrame(root, text="Burst-mönster", padding=6)
    burst_frame.pack(side="top", fill="both", expand=True, padx=20, pady=4)
    burst_tree = ttk.Treeview(burst_frame, columns=("ip", "count", "window"),
                              show="headings", height=3)
    burst_tree.heading("ip", text="IP-adress")
    burst_tree.heading("count", text="Antal försök")
    burst_tree.heading("window", text="Tidsfönster start")
    burst_tree.column("ip", width=300, anchor="center")
    burst_tree.column("count", width=120, anchor="center")
    burst_tree.column("window", width=250, anchor="center")
    burst_tree.pack(fill="both", expand=True)

    log_frame = ttk.LabelFrame(root, text="Körlogg", padding=6)
    log_frame.pack(side="top", fill="both", expand=True, padx=20, pady=4)
    log_text = tk.Text(log_frame, height=6, bg=CARD_BG, fg=TEXT,
                       insertbackground=TEXT, relief="flat", wrap="word")
    log_text.pack(fill="both", expand=True)
    log_text.configure(state="disabled")

    def append_log(msg: str) -> None:
        log_text.configure(state="normal")
        log_text.insert("end", msg + "\n")
        log_text.see("end")
        log_text.configure(state="disabled")

    last_stats: Dict = {}

    def run_analysis() -> None:
        nonlocal last_stats
        path = Path(log_var.get())
        if not path.is_file():
            messagebox.showerror("Fel", f"Loggfil saknas: {path}")
            return
        try:
            append_log(f"Startar analys av {path}")
            stats = analyze_log(path)
            last_stats = stats

            kpi_vars["failed"].set(str(stats["failed_logins"]))
            kpi_vars["ips"].set(str(stats["unique_ips"]))
            kpi_vars["bursts"].set(str(len(stats["bursts"])))
            risk = risk_level_from_stats(stats)
            kpi_vars["risk"].set(risk)

            for row in top_tree.get_children():
                top_tree.delete(row)
            for ip, count in stats["top_ips"]:
                top_tree.insert("", "end", values=(ip, count))

            for row in burst_tree.get_children():
                burst_tree.delete(row)
            for b in stats["bursts"]:
                burst_tree.insert("", "end", values=(b["ip"], b["count"], b["window_start"]))

            append_log(f"Klart: {stats['failed_logins']} misslyckade inloggningar, "
                       f"{len(stats['bursts'])} burst-mönster. Risk: {risk}")
        except Exception as exc:
            append_log(f"FEL: {exc}")
            messagebox.showerror("Fel", str(exc))

    def export_report() -> None:
        if not last_stats:
            messagebox.showinfo("Info", "Kör analys först.")
            return
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = Path(__file__).resolve().parent.parent / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        try:
            txt_path = out_dir / f"security_report_{ts}.txt"
            html_path = out_dir / f"security_report_{ts}.html"
            pdf_path = out_dir / f"security_report_{ts}.pdf"
            generate_text_report(last_stats, txt_path)
            generate_html_report(last_stats, html_path)
            generate_pdf_report(last_stats, pdf_path)
            append_log(f"Exporterade: {txt_path.name}, {html_path.name}, {pdf_path.name}")
            messagebox.showinfo("Export", f"Rapporter sparade i:\n{out_dir}")
        except Exception as exc:
            append_log(f"FEL vid export: {exc}")
            messagebox.showerror("Fel", str(exc))

    ttk.Button(btn_frame, text="▶  KÖR ANALYS", style="Run.TButton",
               command=run_analysis).pack(side="left")
    ttk.Button(btn_frame, text="📄  EXPORTERA PDF / HTML / TXT", style="Export.TButton",
               command=export_report).pack(side="left", padx=12)
    ttk.Button(btn_frame, text="✖  AVSLUTA", style="Quit.TButton",
               command=root.destroy).pack(side="right")

    root.mainloop()


# --- Huvudfunktion ----------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="Analysera säkerhetsloggar och generera rapport.")
    parser.add_argument(
        "logfile",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "logs" / "test_auth.log",
        help="Sökväg till loggfil (standard: ../logs/test_auth.log)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "reports",
        help="Katalog för rapport (standard: ../reports)",
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "logs",
        help="Katalog för analyslogg (standard: ../logs)",
    )
    parser.add_argument("--cli", action="store_true", help="Kör i CLI-läge istället för GUI")
    args = parser.parse_args()

    if not args.cli:
        launch_gui(args.logfile)
        return

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    args.log_dir.mkdir(parents=True, exist_ok=True)

    log_file = args.log_dir / f"python_analyzer_{timestamp}.log"
    txt_report = args.output_dir / f"security_report_{timestamp}.txt"
    html_report = args.output_dir / f"security_report_{timestamp}.html"
    pdf_report = args.output_dir / f"security_report_{timestamp}.pdf"

    setup_logging(log_file)
    logging.info("Startar analys av %s", args.logfile)

    try:
        stats = analyze_log(args.logfile)
        generate_text_report(stats, txt_report)
        generate_html_report(stats, html_report)
        generate_pdf_report(stats, pdf_report)
    except Exception as exc:
        logging.error("Analys misslyckades: %s", exc)
        raise SystemExit(1) from exc

    logging.info("Analys klar.")


if __name__ == "__main__":
    main()