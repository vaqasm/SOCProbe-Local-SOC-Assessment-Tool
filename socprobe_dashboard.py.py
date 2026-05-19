import tkinter as tk
from tkinter import ttk, messagebox
import subprocess
import json
import webbrowser
from datetime import datetime
import os

APP_VERSION = "SOCProbe UI v4 - SOC Monitoring Dashboard"

REQUIRED_EVENT_IDS = [4624, 4625, 4648, 4720, 4728, 4776]

WEIGHTS = {
    "privileged_group": 25,
    "stale_accounts": 20,
    "log_access": 20,
    "disabled_accounts": 10,
    "failed_logons": 10,
    "event_coverage": 10,
    "audit_policy": 5
}

BRUTE_FORCE_PENALTY = 10
PRIV_CHANGE_PENALTY = 5
SCORE_HISTORY_FILE = "soc_score_history.json"

monitoring_enabled = False


def run_ps(command):
    result = subprocess.run(
        ["powershell", "-Command", command],
        capture_output=True,
        text=True
    )
    return result.stdout.strip()


def get_event_count(event_id):
    output = run_ps(
        f"(Get-WinEvent -FilterHashtable @{{LogName='Security'; ID={event_id}}} -MaxEvents 100).Count"
    )
    try:
        return int(output)
    except:
        return 0


def score_control(result, weight):
    return weight if result else 0


def check_privileged_group():
    output = run_ps("Get-ADGroupMember 'Domain Admins' | Select-Object -ExpandProperty SamAccountName")
    members = [m for m in output.splitlines() if m.strip()]
    return len(members) <= 3, members


def check_stale_accounts():
    output = run_ps("""
    $cutoff = (Get-Date).AddDays(-90)
    Get-ADUser -Filter * -Properties LastLogonDate,Enabled |
    Where-Object {$_.Enabled -eq $true -and ($_.LastLogonDate -eq $null -or $_.LastLogonDate -lt $cutoff)} |
    Select-Object -ExpandProperty SamAccountName
    """)
    stale = [x for x in output.splitlines() if x.strip()]
    return len(stale) == 0, stale


def check_logs():
    output = run_ps("Get-WinEvent -LogName Security -MaxEvents 5")
    return bool(output), None


def check_disabled_accounts():
    output = run_ps("""
    $privGroups = @("Domain Admins","Enterprise Admins","Schema Admins","Administrators","Backup Operators")
    foreach ($group in $privGroups) {
        try {
            Get-ADGroupMember $group -Recursive |
            Where-Object {$_.objectClass -eq "user"} |
            ForEach-Object {
                $u = Get-ADUser $_.SamAccountName -Properties Enabled
                if ($u.Enabled -eq $false) { $u.SamAccountName }
            }
        } catch {}
    }
    """)
    disabled = [x for x in output.splitlines() if x.strip()]
    return len(disabled) == 0, disabled


def check_failed_logons():
    count = get_event_count(4625)
    return count > 0, count


def check_event_coverage():
    missing = []
    for eid in REQUIRED_EVENT_IDS:
        if get_event_count(eid) == 0:
            missing.append(eid)
    return len(missing) == 0, missing


def check_audit_policy():
    output = run_ps("auditpol /get /category:*")
    required_terms = ["Logon", "Credential Validation", "User Account Management", "Security Group Management"]
    missing = [term for term in required_terms if term not in output]
    return len(missing) == 0, missing


def detect_bruteforce():
    output = run_ps("""
    Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625} -MaxEvents 100 |
    ForEach-Object {
        $xml = [xml]$_.ToXml()
        $targetUser = ($xml.Event.EventData.Data | Where-Object {$_.Name -eq 'TargetUserName'}).'#text'
        if ($targetUser) { $targetUser }
    }
    """)

    attempts = {}
    for user in output.splitlines():
        user = user.strip()
        if user and user not in ["-", "SYSTEM"]:
            attempts[user] = attempts.get(user, 0) + 1

    return {u: c for u, c in attempts.items() if c >= 5}


def detect_privileged_group_change():
    count = get_event_count(4728)
    return count > 0, count


def get_remediation(control):
    remediations = {
        "Privileged Group Membership": "Reduce Domain Admins to 3 or fewer members and remove unnecessary privileged access.",
        "Stale Account Detection": "Disable stale accounts first, confirm with HR or manager, then delete after review.",
        "Log Accessibility": "Enable Security log collection and verify Event Viewer permissions.",
        "Disabled Account Hygiene": "Remove disabled accounts from privileged groups immediately.",
        "Failed Logon Detection": "Enable failed logon auditing and test with an incorrect password attempt.",
        "Event ID Coverage": "Enable or generate required events: 4624, 4625, 4648, 4720, 4728, and 4776.",
        "Audit Policy Validation": "Enable required audit policies using auditpol and run gpupdate /force."
    }
    return remediations.get(control, "Review control and remediate according to policy.")


def get_frameworks(control):
    mappings = {
        "Privileged Group Membership": ["CIS 5.4", "NIST PR.AC-4", "ISO 27001 A.8.2"],
        "Stale Account Detection": ["CIS 5.3", "NIST PR.AC-6", "ISO 27001 A.5.16"],
        "Log Accessibility": ["CISA Logging Made Easy", "NIST DE.CM-1", "CIS 8.2"],
        "Disabled Account Hygiene": ["CIS 6.2", "ISO 27001 A.5.18", "NIST PR.AC-1"],
        "Failed Logon Detection": ["NIST DE.CM-3", "CIS 8.11", "ISO 27001 A.8.5"],
        "Event ID Coverage": ["CISA Logging Made Easy", "CIS 8.5", "NIST DE.AE-2"],
        "Audit Policy Validation": ["NIST DE.AE-2", "CIS 8.5", "ISO 27001 A.8.15"]
    }
    return mappings.get(control, [])


def build_bar(label, count, max_val):
    filled = int((count / max_val) * 20) if max_val else 0
    filled = min(filled, 20)
    return f"{label}: [{'█' * filled}{' ' * (20 - filled)}] ({count})"


def calculate_soc_maturity(score, findings):
    high = len([f for f in findings if f["severity"] == "High"])

    if score >= 90 and high == 0:
        return "Level 5 - Optimized SOC"
    elif score >= 80:
        return "Level 4 - Managed Detection"
    elif score >= 70:
        return "Level 3 - Detection Capable"
    elif score >= 50:
        return "Level 2 - Basic Monitoring"
    else:
        return "Level 1 - Initial / Limited Visibility"


def ai_explanation(score, tier, maturity, controls, findings):
    failed = [c["control"] for c in controls if c["status"] == "FAIL"]
    high_findings = [f for f in findings if f["severity"] == "High"]

    text = f"SOCProbe assessed the environment at {score}/100 with a {tier} rating. "
    text += f"The SOC maturity level is {maturity}. "

    if failed:
        text += f"Primary control gaps include: {', '.join(failed)}. "
    else:
        text += "All baseline weighted controls passed across identity, logging, audit policy, and event visibility. "

    if high_findings:
        text += "High-severity activity was detected, such as brute-force attempts or privileged group changes. Immediate investigation is recommended. "
    else:
        text += "No high-severity detection findings were identified. "

    text += "This shows that compliance readiness and security monitoring should be evaluated together."
    return text


def save_score_history(score, tier):
    history = []

    if os.path.exists(SCORE_HISTORY_FILE):
        try:
            with open(SCORE_HISTORY_FILE, "r") as f:
                history = json.load(f)
        except:
            history = []

    history.append({
        "time": str(datetime.now()),
        "score": score,
        "tier": tier
    })

    history = history[-10:]

    with open(SCORE_HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=4)

    return history


def generate_html_report(report):
    pass_count = len([c for c in report["controls"] if c["status"] == "PASS"])
    fail_count = len([c for c in report["controls"] if c["status"] == "FAIL"])
    high_count = len([f for f in report["findings"] if f["severity"] == "High"])
    med_count = len([f for f in report["findings"] if f["severity"] == "Medium"])

    control_rows = ""
    for c in report["controls"]:
        cls = "pass" if c["status"] == "PASS" else "fail"
        control_rows += f"<tr class='{cls}'><td>{c['control']}</td><td>{c['status']}</td><td>{c['earned']}/{c['weight']}</td></tr>"

    finding_rows = ""
    for f in report["findings"]:
        finding_rows += f"""
        <tr>
            <td>{f["control"]}</td>
            <td>{f["severity"]}</td>
            <td>{f["issue"]}</td>
            <td>{f["remediation"]}</td>
            <td>{", ".join(f["frameworks"])}</td>
            <td>{f.get("mitre_attack", "N/A")}</td>
        </tr>
        """

    history_rows = ""
    for h in report["score_history"]:
        history_rows += f"<tr><td>{h['time']}</td><td>{h['score']}</td><td>{h['tier']}</td></tr>"

    html = f"""
    <html>
    <head>
        <title>SOCProbe Executive Report</title>
        <style>
            body {{ font-family: Segoe UI, Arial; background:#f4f6f8; padding:30px; }}
            .card {{ background:white; padding:20px; margin-bottom:20px; border-radius:12px; box-shadow:0 2px 8px #ccc; }}
            h1 {{ color:#003366; }}
            .score {{ font-size:44px; font-weight:bold; color:#003366; }}
            .tier {{ font-size:26px; font-weight:bold; }}
            table {{ width:100%; border-collapse:collapse; margin-top:10px; }}
            th {{ background:#003366; color:white; padding:10px; }}
            td {{ padding:10px; border:1px solid #ddd; }}
            .pass {{ background:#d4edda; }}
            .fail {{ background:#f8d7da; }}
            .metric {{ display:inline-block; margin-right:25px; font-size:18px; }}
        </style>
    </head>
    <body>
        <div class="card">
            <h1>SOCProbe Executive SOC Readiness Report</h1>
            <p><b>Version:</b> {APP_VERSION}</p>
            <p><b>Run Time:</b> {report["run_time"]}</p>
            <div class="score">{report["score"]}/100</div>
            <div class="tier">{report["risk_tier"]}</div>
            <p><b>SOC Maturity:</b> {report["soc_maturity"]}</p>
        </div>

        <div class="card">
            <h2>Executive Summary</h2>
            <p>{report["ai_style_summary"]}</p>
        </div>

        <div class="card">
            <h2>Dashboard Summary</h2>
            <span class="metric">Passed Controls: {pass_count}</span>
            <span class="metric">Failed Controls: {fail_count}</span>
            <span class="metric">High Findings: {high_count}</span>
            <span class="metric">Medium Findings: {med_count}</span>
        </div>

        <div class="card">
            <h2>Control Results</h2>
            <table>
                <tr><th>Control</th><th>Status</th><th>Score</th></tr>
                {control_rows}
            </table>
        </div>

        <div class="card">
            <h2>Findings, Remediation, and MITRE Mapping</h2>
            <table>
                <tr><th>Control</th><th>Severity</th><th>Issue</th><th>Remediation</th><th>Frameworks</th><th>MITRE ATT&CK</th></tr>
                {finding_rows}
            </table>
        </div>

        <div class="card">
            <h2>Score Trend History</h2>
            <table>
                <tr><th>Time</th><th>Score</th><th>Tier</th></tr>
                {history_rows}
            </table>
        </div>
    </body>
    </html>
    """

    with open("soc_report.html", "w", encoding="utf-8") as f:
        f.write(html)


def run_assessment():
    total_score = 0
    findings = []
    controls = []

    checks = [
        ("Privileged Group Membership", "privileged_group", check_privileged_group),
        ("Stale Account Detection", "stale_accounts", check_stale_accounts),
        ("Log Accessibility", "log_access", check_logs),
        ("Disabled Account Hygiene", "disabled_accounts", check_disabled_accounts),
        ("Failed Logon Detection", "failed_logons", check_failed_logons),
        ("Event ID Coverage", "event_coverage", check_event_coverage),
        ("Audit Policy Validation", "audit_policy", check_audit_policy),
    ]

    for control_name, weight_key, func in checks:
        result, data = func()
        weight = WEIGHTS[weight_key]
        earned = score_control(result, weight)
        total_score += earned

        controls.append({
            "control": control_name,
            "status": "PASS" if result else "FAIL",
            "earned": earned,
            "weight": weight,
            "data": data
        })

        if not result:
            findings.append({
                "control": control_name,
                "severity": "Medium",
                "issue": f"{control_name} failed. Details: {data}",
                "remediation": get_remediation(control_name),
                "frameworks": get_frameworks(control_name)
            })

    brute_force = detect_bruteforce()

    if brute_force:
        total_score -= BRUTE_FORCE_PENALTY
        findings.append({
            "control": "Brute Force Detection",
            "severity": "High",
            "issue": f"Potential brute force detected: {brute_force}",
            "remediation": "Investigate affected accounts, review source workstation/IP, and enforce account lockout policy.",
            "frameworks": ["NIST DE.CM-3", "CIS 8.11", "ISO 27001 A.8.5"],
            "mitre_attack": "T1110 - Brute Force"
        })

    priv_change, count = detect_privileged_group_change()

    if priv_change:
        total_score -= PRIV_CHANGE_PENALTY
        findings.append({
            "control": "Privileged Group Change Detection",
            "severity": "High",
            "issue": f"Privileged group change detected. Event ID 4728 count: {count}",
            "remediation": "Review Domain Admins and confirm all privileged group changes were authorized.",
            "frameworks": ["CIS 5.4", "NIST PR.AC-4", "ISO 27001 A.8.2"],
            "mitre_attack": "T1098 - Account Manipulation"
        })

    if total_score < 0:
        total_score = 0

    if total_score >= 85 and not findings:
        tier = "HIGH READINESS"
    elif total_score >= 70:
        tier = "MODERATE"
    elif total_score >= 50:
        tier = "LOW"
    else:
        tier = "POOR"

    maturity = calculate_soc_maturity(total_score, findings)
    explanation = ai_explanation(total_score, tier, maturity, controls, findings)
    history = save_score_history(total_score, tier)

    report = {
        "tool_name": "SOCProbe Local SOC Monitoring Dashboard",
        "version": APP_VERSION,
        "run_time": str(datetime.now()),
        "required_event_ids": REQUIRED_EVENT_IDS,
        "score": total_score,
        "risk_tier": tier,
        "soc_maturity": maturity,
        "controls": controls,
        "findings": findings,
        "score_history": history,
        "ai_style_summary": explanation
    }

    with open("soc_report.json", "w") as f:
        json.dump(report, f, indent=4)

    generate_html_report(report)
    return report


def open_report():
    subprocess.run(["notepad", "soc_report.json"])


def open_html_report():
    webbrowser.open("soc_report.html")


def open_history():
    if os.path.exists(SCORE_HISTORY_FILE):
        subprocess.run(["notepad", SCORE_HISTORY_FILE])
    else:
        messagebox.showinfo("No History", "No score history file exists yet.")


def update_ui(report):
    score = report["score"]

    score_color = "green" if score >= 85 else "orange" if score >= 70 else "red"
    score_label.config(text=f"{score} / 100", fg=score_color)

    tier = report["risk_tier"]
    tier_color = "green" if tier == "HIGH READINESS" else "orange" if tier == "MODERATE" else "red"
    tier_label.config(text=tier, fg=tier_color)

    maturity_label.config(text=report["soc_maturity"])
    time_label.config(text=f"Last Scan: {report['run_time']}")

    for item in controls_table.get_children():
        controls_table.delete(item)

    for control in report["controls"]:
        tag = "pass" if control["status"] == "PASS" else "fail"
        controls_table.insert(
            "",
            tk.END,
            values=(control["control"], control["status"], f"{control['earned']}/{control['weight']}"),
            tags=(tag,)
        )

    passed = len([c for c in report["controls"] if c["status"] == "PASS"])
    failed = len([c for c in report["controls"] if c["status"] == "FAIL"])
    high = len([f for f in report["findings"] if f["severity"] == "High"])
    medium = len([f for f in report["findings"] if f["severity"] == "Medium"])

    kpi_label.config(
        text=f"Controls: {passed} PASS | {failed} FAIL    Findings: {high} HIGH | {medium} MEDIUM"
    )

    chart_text.config(
        text=(
            build_bar("PASS", passed, 7) + "   " + build_bar("FAIL", failed, 7) + "\n" +
            build_bar("HIGH", high, 5) + "   " + build_bar("MEDIUM", medium, 5)
        )
    )

    ai_box.delete("1.0", tk.END)
    ai_box.insert(tk.END, report["ai_style_summary"])

    alert_box.delete("1.0", tk.END)
    high_findings = [f for f in report["findings"] if f["severity"] == "High"]

    if high_findings:
        for f in high_findings:
            alert_box.insert(tk.END, f"ACTIVE ALERT: {f['control']} | {f['issue']} | MITRE: {f.get('mitre_attack', 'N/A')}\n")
    else:
        alert_box.insert(tk.END, "No active high severity alerts detected.\n")

    for item in findings_table.get_children():
        findings_table.delete(item)

    for finding in report["findings"]:
        sev = finding["severity"].lower()
        findings_table.insert(
            "",
            tk.END,
            values=(
                finding["control"],
                finding["severity"],
                finding["issue"],
                finding.get("mitre_attack", "N/A")
            ),
            tags=(sev,)
        )


def start_scan():
    try:
        report = run_assessment()
        update_ui(report)

        if any(f["severity"] == "High" for f in report["findings"]):
            messagebox.showwarning(
                "High Risk Detected",
                "High severity security activity was detected. Review findings immediately."
            )

    except Exception as e:
        messagebox.showerror("Error", str(e))


def monitor_loop():
    global monitoring_enabled

    if monitoring_enabled:
        try:
            report = run_assessment()
            update_ui(report)
        except Exception as e:
            alert_box.delete("1.0", tk.END)
            alert_box.insert(tk.END, f"Monitoring error: {e}")

        root.after(15000, monitor_loop)


def start_monitoring():
    global monitoring_enabled
    monitoring_enabled = True
    monitor_status_label.config(text="Monitoring: ON", fg="green")
    monitor_loop()


def stop_monitoring():
    global monitoring_enabled
    monitoring_enabled = False
    monitor_status_label.config(text="Monitoring: OFF", fg="red")


def on_finding_click(event):
    selected = findings_table.focus()
    if not selected:
        return

    values = findings_table.item(selected, "values")
    if not values:
        return

    detail = f"""
Control: {values[0]}
Severity: {values[1]}
Issue: {values[2]}
MITRE ATT&CK: {values[3]}

Suggested investigation:
- Verify whether the activity was expected or authorized.
- Review related Windows Security events.
- Check affected account, source workstation, and timestamps.
- Apply remediation guidance from the executive report.
"""
    messagebox.showinfo("Finding Drill-Down", detail)


root = tk.Tk()
root.title(APP_VERSION)
root.geometry("1280x920")
root.configure(bg="#eef2f5")

style = ttk.Style()
style.theme_use("default")
style.configure("Treeview", background="white", foreground="black", rowheight=28, fieldbackground="white")
style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"), background="#003366", foreground="white")
style.map("Treeview", background=[("selected", "#0078D7")])

header = tk.Frame(root, bg="#003366", height=80)
header.pack(fill="x")

title = tk.Label(header, text=APP_VERSION, font=("Segoe UI", 20, "bold"), fg="white", bg="#003366")
title.pack(pady=10)

subtitle = tk.Label(
    header,
    text="Active Directory + Windows Security Log Assessment | NIST CSF • CIS Controls • ISO 27001 • MITRE ATT&CK",
    font=("Segoe UI", 10),
    fg="white",
    bg="#003366"
)
subtitle.pack()

top_frame = tk.Frame(root, bg="#eef2f5")
top_frame.pack(pady=14)

score_card = tk.Frame(top_frame, bg="white", padx=20, pady=12, relief="groove", bd=1)
score_card.grid(row=0, column=0, padx=10)

tk.Label(score_card, text="SOC Readiness Score", font=("Segoe UI", 11), bg="white").pack()
score_label = tk.Label(score_card, text="-- / 100", font=("Segoe UI", 24, "bold"), fg="blue", bg="white")
score_label.pack()

tier_card = tk.Frame(top_frame, bg="white", padx=20, pady=12, relief="groove", bd=1)
tier_card.grid(row=0, column=1, padx=10)

tk.Label(tier_card, text="Risk Tier", font=("Segoe UI", 11), bg="white").pack()
tier_label = tk.Label(tier_card, text="Not scanned", font=("Segoe UI", 20, "bold"), fg="gray", bg="white")
tier_label.pack()

maturity_card = tk.Frame(top_frame, bg="white", padx=20, pady=12, relief="groove", bd=1)
maturity_card.grid(row=0, column=2, padx=10)

tk.Label(maturity_card, text="SOC Maturity", font=("Segoe UI", 11), bg="white").pack()
maturity_label = tk.Label(maturity_card, text="Not scanned", font=("Segoe UI", 13, "bold"), fg="#003366", bg="white")
maturity_label.pack()

kpi_card = tk.Frame(top_frame, bg="white", padx=20, pady=12, relief="groove", bd=1)
kpi_card.grid(row=0, column=3, padx=10)

tk.Label(kpi_card, text="Dashboard Summary", font=("Segoe UI", 11), bg="white").pack()
kpi_label = tk.Label(kpi_card, text="Controls: 0 PASS | 0 FAIL    Findings: 0 HIGH | 0 MEDIUM", font=("Segoe UI", 10, "bold"), fg="#003366", bg="white")
kpi_label.pack()

button_frame = tk.Frame(root, bg="#eef2f5")
button_frame.pack(pady=5)

tk.Button(button_frame, text="Run SOC Assessment", font=("Segoe UI", 11, "bold"), bg="#003366", fg="white", padx=12, pady=5, command=start_scan).grid(row=0, column=0, padx=6)
tk.Button(button_frame, text="Start Monitoring", font=("Segoe UI", 11), bg="#198754", fg="white", padx=12, pady=5, command=start_monitoring).grid(row=0, column=1, padx=6)
tk.Button(button_frame, text="Stop Monitoring", font=("Segoe UI", 11), bg="#dc3545", fg="white", padx=12, pady=5, command=stop_monitoring).grid(row=0, column=2, padx=6)
tk.Button(button_frame, text="Open JSON Report", font=("Segoe UI", 11), padx=12, pady=5, command=open_report).grid(row=0, column=3, padx=6)
tk.Button(button_frame, text="Open Executive Report", font=("Segoe UI", 11), padx=12, pady=5, command=open_html_report).grid(row=0, column=4, padx=6)
tk.Button(button_frame, text="Open Score History", font=("Segoe UI", 11), padx=12, pady=5, command=open_history).grid(row=0, column=5, padx=6)

monitor_status_label = tk.Label(root, text="Monitoring: OFF", font=("Segoe UI", 10, "bold"), fg="red", bg="#eef2f5")
monitor_status_label.pack()

time_label = tk.Label(root, text="Last Scan: Not run", font=("Segoe UI", 10), bg="#eef2f5")
time_label.pack(pady=4)

alert_frame = tk.LabelFrame(root, text="Active Alert Panel", font=("Segoe UI", 11, "bold"), bg="#eef2f5", padx=10, pady=8)
alert_frame.pack(fill="x", padx=20, pady=6)

alert_box = tk.Text(alert_frame, height=3, width=150, font=("Consolas", 10), bg="#fff3cd")
alert_box.pack(fill="x")
alert_box.insert(tk.END, "No scan has been run yet.\n")

control_frame = tk.LabelFrame(root, text="Control Results", font=("Segoe UI", 11, "bold"), bg="#eef2f5", padx=10, pady=8)
control_frame.pack(fill="x", padx=20, pady=6)

columns = ("Control", "Status", "Score")
controls_table = ttk.Treeview(control_frame, columns=columns, show="headings", height=7)

for col in columns:
    controls_table.heading(col, text=col)
    controls_table.column(col, width=390)

controls_table.tag_configure("pass", background="#d4edda")
controls_table.tag_configure("fail", background="#f8d7da")
controls_table.pack(fill="x")

chart_frame = tk.LabelFrame(root, text="Visual Summary", font=("Segoe UI", 11, "bold"), bg="#eef2f5", padx=10, pady=8)
chart_frame.pack(fill="x", padx=20, pady=6)

chart_text = tk.Label(chart_frame, text="Control Chart: Not scanned", font=("Consolas", 11), bg="#eef2f5", fg="#003366", justify="left")
chart_text.pack(anchor="w")

summary_frame = tk.LabelFrame(root, text="Executive Summary", font=("Segoe UI", 11, "bold"), bg="#eef2f5", padx=10, pady=8)
summary_frame.pack(fill="x", padx=20, pady=6)

ai_box = tk.Text(summary_frame, height=3, width=145, font=("Consolas", 10))
ai_box.pack(fill="x")

findings_frame = tk.LabelFrame(root, text="Findings Table - Double Click a Finding for Drill-Down", font=("Segoe UI", 11, "bold"), bg="#eef2f5", padx=10, pady=8)
findings_frame.pack(fill="both", expand=True, padx=20, pady=6)

finding_columns = ("Control", "Severity", "Issue", "MITRE ATT&CK")
findings_table = ttk.Treeview(findings_frame, columns=finding_columns, show="headings", height=8)

for col in finding_columns:
    findings_table.heading(col, text=col)

findings_table.column("Control", width=260)
findings_table.column("Severity", width=120)
findings_table.column("Issue", width=650)
findings_table.column("MITRE ATT&CK", width=220)

findings_table.tag_configure("high", background="#f8d7da")
findings_table.tag_configure("medium", background="#fff3cd")
findings_table.tag_configure("low", background="#d1ecf1")

findings_table.bind("<Double-1>", on_finding_click)
findings_table.pack(fill="both", expand=True)

footer = tk.Label(
    root,
    text="SOCProbe Capstone Prototype | Real-time monitoring | MITRE mapping | Score trend | Executive reporting",
    font=("Segoe UI", 9),
    fg="#555555",
    bg="#eef2f5"
)
footer.pack(pady=5)

root.mainloop()