import tkinter as tk
from tkinter import ttk, messagebox
import subprocess
import json
import webbrowser
from datetime import datetime
import os

APP_VERSION = "SOCProbe UI v6 - Purple Threat Indicator Dashboard"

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


def get_remediation(control):
    remediations = {
        "Privileged Group Membership": "Reduce Domain Admins membership and remove unnecessary privileged access.",
        "Stale Account Detection": "Disable stale accounts first, confirm with HR/manager, then remove after review.",
        "Log Accessibility": "Enable Security log collection and verify Event Viewer permissions.",
        "Disabled Account Hygiene": "Remove disabled accounts from privileged groups immediately.",
        "Failed Logon Detection": "Enable failed logon auditing and test with incorrect password attempts.",
        "Event ID Coverage": "Enable or generate required events: 4624, 4625, 4648, 4720, 4728, and 4776.",
        "Audit Policy Validation": "Enable required audit policies using auditpol and run gpupdate /force.",
        "Brute Force Detection": "Investigate affected accounts, review source workstation/IP, and enforce account lockout policy.",
        "Privileged Group Change Detection": "Review Domain Admins and confirm all privileged group changes were authorized."
    }
    return remediations.get(control, "Review control and remediate according to policy.")


def category_for_control(control):
    if control in ["Privileged Group Membership", "Stale Account Detection", "Disabled Account Hygiene", "Failed Logon Detection", "Brute Force Detection"]:
        return "Account Security"
    if control in ["Log Accessibility", "Event ID Coverage"]:
        return "AD Infrastructure"
    if control in ["Audit Policy Validation"]:
        return "Group Policy Security"
    if control in ["Privileged Group Change Detection"]:
        return "AD Delegation"
    return "Hybrid Security"


def indicator_description(control):
    descriptions = {
        "Privileged Group Membership": "Checks whether highly privileged groups have excessive members.",
        "Stale Account Detection": "Looks for enabled accounts that are stale or have never logged in.",
        "Log Accessibility": "Validates that Windows Security logs can be accessed for monitoring.",
        "Disabled Account Hygiene": "Checks whether disabled accounts still exist in privileged groups.",
        "Failed Logon Detection": "Verifies visibility into failed logon activity using Event ID 4625.",
        "Event ID Coverage": "Checks whether important Windows Security Event IDs are present.",
        "Audit Policy Validation": "Validates that required audit policy categories are enabled.",
        "Brute Force Detection": "Detects repeated failed logons that may indicate password guessing.",
        "Privileged Group Change Detection": "Detects privileged group membership changes using Event ID 4728."
    }
    return descriptions.get(control, "Security indicator generated by SOCProbe.")


def selected_framework_summary():
    frameworks = []
    if framework_nist_var.get():
        frameworks.append("NIST")
    if framework_cis_var.get():
        frameworks.append("CIS")
    if framework_iso_var.get():
        frameworks.append("ISO 27001")
    if framework_mitre_var.get():
        frameworks.append("MITRE ATT&CK")
    return frameworks


def filter_frameworks(frameworks):
    selected = []
    for fw in frameworks:
        fw_upper = fw.upper()
        if framework_nist_var.get() and "NIST" in fw_upper:
            selected.append(fw)
        elif framework_cis_var.get() and "CIS" in fw_upper:
            selected.append(fw)
        elif framework_iso_var.get() and "ISO" in fw_upper:
            selected.append(fw)
    return selected if selected else ["Framework not selected"]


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
    high = len([f for f in findings if f["severity"] == "High"])
    failed = len([c for c in controls if c["status"] == "FAIL"])

    return (
        f"SOCProbe assessed the selected environment at {score}/100 with a {tier} rating. "
        f"The maturity level is {maturity}. "
        f"{failed} selected controls failed and {high} high-severity indicators were identified. "
        f"The dashboard combines identity, logging, audit, detection, and framework mapping into a threat-indicator view."
    )


def save_score_history(score, tier):
    history = []
    if os.path.exists(SCORE_HISTORY_FILE):
        try:
            with open(SCORE_HISTORY_FILE, "r") as f:
                history = json.load(f)
        except:
            history = []
    history.append({"time": str(datetime.now()), "score": score, "tier": tier})
    history = history[-10:]
    with open(SCORE_HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=4)
    return history


def selected_scope_summary():
    scope = []
    if scan_ad_var.get():
        scope.append("Active Directory")
    if scan_logs_var.get():
        scope.append("Windows Security Logs")
    if scan_audit_var.get():
        scope.append("Audit Policy")
    if scan_detection_var.get():
        scope.append("Detection Rules")
    return scope


def generate_html_report(report):
    finding_rows = ""
    for f in report["findings"]:
        finding_rows += f"""
        <tr>
            <td>{f["category"]}</td>
            <td>{f["control"]}</td>
            <td>{f["description"]}</td>
            <td>{f["severity"]}</td>
            <td>{", ".join(f["frameworks"])}</td>
            <td>{f.get("mitre_attack", "N/A")}</td>
        </tr>
        """

    html = f"""
    <html>
    <head>
        <title>SOCProbe Purple Report</title>
        <style>
            body {{ background:#19171d; color:#f5f5f5; font-family:Segoe UI, Arial; padding:30px; }}
            .card {{ background:#211d28; border:1px solid #8a2be2; border-radius:18px; padding:22px; margin-bottom:25px; }}
            h1 {{ color:#c084fc; }}
            .score {{ font-size:44px; font-weight:bold; color:#a3e635; }}
            .tier {{ font-size:26px; font-weight:bold; color:#facc15; }}
            table {{ width:100%; border-collapse:collapse; background:#211d28; }}
            th {{ background:linear-gradient(90deg,#4c1d95,#7e22ce); color:white; padding:14px; text-align:left; }}
            td {{ padding:14px; border-bottom:1px solid #3a3543; color:#d1d5db; }}
        </style>
    </head>
    <body>
        <div class="card">
            <h1>{APP_VERSION}</h1>
            <p><b>Run Time:</b> {report["run_time"]}</p>
            <p><b>Selected Scope:</b> {", ".join(report["selected_scope"])}</p>
            <p><b>Selected Frameworks:</b> {", ".join(report["selected_frameworks"])}</p>
            <div class="score">{report["score"]}/100</div>
            <div class="tier">{report["risk_tier"]}</div>
            <p><b>SOC Maturity:</b> {report["soc_maturity"]}</p>
        </div>

        <div class="card">
            <h2>Executive Summary</h2>
            <p>{report["ai_style_summary"]}</p>
        </div>

        <div class="card">
            <h2>Threat Indicator Findings</h2>
            <table>
                <tr>
                    <th>Category</th>
                    <th>Indicator Name</th>
                    <th>Description</th>
                    <th>Severity</th>
                    <th>Framework</th>
                    <th>IOE/IOC</th>
                </tr>
                {finding_rows}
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

    checks = []

    if scan_ad_var.get():
        checks.extend([
            ("Privileged Group Membership", "privileged_group", check_privileged_group),
            ("Stale Account Detection", "stale_accounts", check_stale_accounts),
            ("Disabled Account Hygiene", "disabled_accounts", check_disabled_accounts),
        ])

    if scan_logs_var.get():
        checks.extend([
            ("Log Accessibility", "log_access", check_logs),
            ("Failed Logon Detection", "failed_logons", check_failed_logons),
            ("Event ID Coverage", "event_coverage", check_event_coverage),
        ])

    if scan_audit_var.get():
        checks.append(("Audit Policy Validation", "audit_policy", check_audit_policy))

    if not checks:
        messagebox.showwarning("No Scan Selected", "Please select at least one scan scope.")
        return None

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
            frameworks = filter_frameworks(get_frameworks(control_name))
            findings.append({
                "category": category_for_control(control_name),
                "control": control_name,
                "description": indicator_description(control_name),
                "severity": "Medium",
                "issue": f"{control_name} failed. Details: {data}",
                "remediation": get_remediation(control_name),
                "frameworks": frameworks,
                "mitre_attack": "IOE"
            })

    possible_score = sum(c["weight"] for c in controls)
    total_score = round((total_score / possible_score) * 100) if possible_score else 0

    if scan_detection_var.get():
        brute_force = detect_bruteforce()
        if brute_force:
            total_score -= BRUTE_FORCE_PENALTY
            findings.append({
                "category": "Account Security",
                "control": "Brute Force Detection",
                "description": "Detects repeated failed logons that may indicate password guessing or credential attack activity.",
                "severity": "High",
                "issue": f"Potential brute force detected: {brute_force}",
                "remediation": get_remediation("Brute Force Detection"),
                "frameworks": filter_frameworks(["NIST DE.CM-3", "CIS 8.11", "ISO 27001 A.8.5"]),
                "mitre_attack": "T1110 - Brute Force" if framework_mitre_var.get() else "Not selected"
            })

        priv_change, count = detect_privileged_group_change()
        if priv_change:
            total_score -= PRIV_CHANGE_PENALTY
            findings.append({
                "category": "AD Delegation",
                "control": "Privileged Group Change Detection",
                "description": "Detects changes to privileged groups that could indicate privilege escalation or administrative misuse.",
                "severity": "High",
                "issue": f"Privileged group change detected. Event ID 4728 count: {count}",
                "remediation": get_remediation("Privileged Group Change Detection"),
                "frameworks": filter_frameworks(["CIS 5.4", "NIST PR.AC-4", "ISO 27001 A.8.2"]),
                "mitre_attack": "T1098 - Account Manipulation" if framework_mitre_var.get() else "Not selected"
            })

    total_score = max(total_score, 0)

    high_count = len([f for f in findings if f["severity"] == "High"])
    if total_score >= 85 and high_count == 0:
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
        "tool_name": "SOCProbe Purple Threat Indicator Dashboard",
        "version": APP_VERSION,
        "run_time": str(datetime.now()),
        "selected_scope": selected_scope_summary(),
        "selected_frameworks": selected_framework_summary(),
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
    if report is None:
        return

    score_label.config(text=f"{report['score']} / 100")
    tier_label.config(text=report["risk_tier"])
    maturity_label.config(text=report["soc_maturity"])
    summary_text.delete("1.0", tk.END)
    summary_text.insert(tk.END, report["ai_style_summary"])

    for item in indicator_table.get_children():
        indicator_table.delete(item)

    for f in report["findings"]:
        tag = f["severity"].lower()
        indicator_table.insert(
            "",
            tk.END,
            values=(
                f["category"],
                f["control"],
                f["description"],
                f["severity"],
                ", ".join(f["frameworks"]),
                f.get("mitre_attack", "N/A")
            ),
            tags=(tag,)
        )

    alert_text.delete("1.0", tk.END)
    high_findings = [f for f in report["findings"] if f["severity"] == "High"]

    if high_findings:
        for f in high_findings:
            alert_text.insert(tk.END, f"ACTIVE ALERT: {f['control']} | {f['issue']} | {f.get('mitre_attack', 'N/A')}\n")
    else:
        alert_text.insert(tk.END, "No active high severity alerts detected.\n")


def start_scan():
    report = run_assessment()
    update_ui(report)
    if report and any(f["severity"] == "High" for f in report["findings"]):
        messagebox.showwarning("High Risk Detected", "High severity indicators detected. Review the indicator table.")


def monitor_loop():
    global monitoring_enabled
    if monitoring_enabled:
        report = run_assessment()
        update_ui(report)
        root.after(15000, monitor_loop)


def start_monitoring():
    global monitoring_enabled
    monitoring_enabled = True
    monitor_status.config(text="Monitoring: ON", fg="#a3e635")
    monitor_loop()


def stop_monitoring():
    global monitoring_enabled
    monitoring_enabled = False
    monitor_status.config(text="Monitoring: OFF", fg="#f87171")


def on_indicator_click(event):
    selected = indicator_table.focus()
    if not selected:
        return

    values = indicator_table.item(selected, "values")
    if not values:
        return

    detail = f"""
Category: {values[0]}
Indicator: {values[1]}
Description: {values[2]}
Severity: {values[3]}
Framework: {values[4]}
IOE/IOC: {values[5]}

Suggested investigation:
- Review related Windows Security events.
- Validate whether the activity was expected.
- Confirm affected account, source machine, and timestamp.
- Apply remediation from the generated executive report.
"""
    messagebox.showinfo("Indicator Drill-Down", detail)


# =========================
# UI
# =========================

root = tk.Tk()
root.title(APP_VERSION)
root.geometry("1450x900")
root.configure(bg="#19171d")

style = ttk.Style()
style.theme_use("default")
style.configure(
    "Treeview",
    background="#19171d",
    foreground="#d1d5db",
    fieldbackground="#19171d",
    rowheight=70,
    borderwidth=0,
    font=("Segoe UI", 10)
)
style.configure(
    "Treeview.Heading",
    background="#5b21b6",
    foreground="white",
    font=("Segoe UI", 11, "bold"),
    padding=12
)
style.map("Treeview", background=[("selected", "#6d28d9")])

header = tk.Frame(root, bg="#19171d")
header.pack(fill="x", padx=30, pady=18)

title = tk.Label(
    header,
    text=APP_VERSION,
    font=("Segoe UI", 22, "bold"),
    fg="white",
    bg="#19171d"
)
title.pack(anchor="w")

subtitle = tk.Label(
    header,
    text="Purple-style Active Directory Threat Indicator Dashboard | SOC Readiness • Detections • Framework Mapping",
    font=("Segoe UI", 10),
    fg="#c4b5fd",
    bg="#19171d"
)
subtitle.pack(anchor="w")

tabs_frame = tk.Frame(root, bg="#2e163f", highlightbackground="#a855f7", highlightthickness=1)
tabs_frame.pack(fill="x", padx=30, pady=8)

tabs = [
    "Account Security",
    "AD Delegation",
    "AD Infrastructure",
    "Entra ID",
    "Group Policy Security",
    "Hybrid Security",
    "Kerberos Security",
    "Okta"
]

for i, tab in enumerate(tabs):
    bg = "#7e22ce" if i == 0 else "#2e163f"
    tk.Label(
        tabs_frame,
        text=tab,
        font=("Segoe UI", 10, "bold"),
        fg="white",
        bg=bg,
        padx=24,
        pady=12
    ).pack(side="left", padx=2)

options_frame = tk.Frame(root, bg="#19171d")
options_frame.pack(fill="x", padx=30, pady=8)

scan_ad_var = tk.BooleanVar(value=True)
scan_logs_var = tk.BooleanVar(value=True)
scan_audit_var = tk.BooleanVar(value=True)
scan_detection_var = tk.BooleanVar(value=True)

framework_nist_var = tk.BooleanVar(value=True)
framework_cis_var = tk.BooleanVar(value=True)
framework_iso_var = tk.BooleanVar(value=True)
framework_mitre_var = tk.BooleanVar(value=True)

def dark_check(parent, text, var):
    return tk.Checkbutton(
        parent,
        text=text,
        variable=var,
        bg="#19171d",
        fg="white",
        selectcolor="#2e163f",
        activebackground="#19171d",
        activeforeground="white"
    )

tk.Label(options_frame, text="Scan Scope:", bg="#19171d", fg="#c084fc", font=("Segoe UI", 10, "bold")).pack(side="left", padx=6)
dark_check(options_frame, "Active Directory", scan_ad_var).pack(side="left")
dark_check(options_frame, "Security Logs", scan_logs_var).pack(side="left")
dark_check(options_frame, "Audit Policy", scan_audit_var).pack(side="left")
dark_check(options_frame, "Detection Rules", scan_detection_var).pack(side="left")

tk.Label(options_frame, text="Frameworks:", bg="#19171d", fg="#c084fc", font=("Segoe UI", 10, "bold")).pack(side="left", padx=18)
dark_check(options_frame, "NIST", framework_nist_var).pack(side="left")
dark_check(options_frame, "CIS", framework_cis_var).pack(side="left")
dark_check(options_frame, "ISO 27001", framework_iso_var).pack(side="left")
dark_check(options_frame, "MITRE", framework_mitre_var).pack(side="left")

cards_frame = tk.Frame(root, bg="#19171d")
cards_frame.pack(fill="x", padx=30, pady=12)

def card(parent, title_text, value_text):
    frame = tk.Frame(parent, bg="#211d28", highlightbackground="#7e22ce", highlightthickness=1, padx=20, pady=12)
    tk.Label(frame, text=title_text, fg="#c4b5fd", bg="#211d28", font=("Segoe UI", 10, "bold")).pack(anchor="w")
    label = tk.Label(frame, text=value_text, fg="white", bg="#211d28", font=("Segoe UI", 18, "bold"))
    label.pack(anchor="w")
    frame.pack(side="left", padx=8)
    return label

score_label = card(cards_frame, "SOC Readiness Score", "-- / 100")
tier_label = card(cards_frame, "Risk Tier", "Not scanned")
maturity_label = card(cards_frame, "SOC Maturity", "Not scanned")

button_frame = tk.Frame(root, bg="#19171d")
button_frame.pack(fill="x", padx=30, pady=8)

def purple_button(text, command):
    return tk.Button(
        button_frame,
        text=text,
        command=command,
        bg="#7e22ce",
        fg="white",
        activebackground="#9333ea",
        activeforeground="white",
        font=("Segoe UI", 10, "bold"),
        padx=14,
        pady=8,
        bd=0
    )

purple_button("Run SOC Assessment", start_scan).pack(side="left", padx=6)
purple_button("Start Monitoring", start_monitoring).pack(side="left", padx=6)
purple_button("Stop Monitoring", stop_monitoring).pack(side="left", padx=6)
purple_button("Open JSON Report", open_report).pack(side="left", padx=6)
purple_button("Open Executive Report", open_html_report).pack(side="left", padx=6)
purple_button("Open Score History", open_history).pack(side="left", padx=6)

monitor_status = tk.Label(button_frame, text="Monitoring: OFF", fg="#f87171", bg="#19171d", font=("Segoe UI", 10, "bold"))
monitor_status.pack(side="left", padx=16)

alert_frame = tk.LabelFrame(root, text="Active Alert Panel", fg="#c084fc", bg="#19171d", font=("Segoe UI", 11, "bold"))
alert_frame.pack(fill="x", padx=30, pady=8)

alert_text = tk.Text(alert_frame, height=3, bg="#211d28", fg="#facc15", insertbackground="white", font=("Consolas", 10), bd=0)
alert_text.pack(fill="x", padx=8, pady=8)
alert_text.insert(tk.END, "No scan has been run yet.\n")

summary_frame = tk.LabelFrame(root, text="Executive Summary", fg="#c084fc", bg="#19171d", font=("Segoe UI", 11, "bold"))
summary_frame.pack(fill="x", padx=30, pady=8)

summary_text = tk.Text(summary_frame, height=3, bg="#211d28", fg="#d1d5db", insertbackground="white", font=("Consolas", 10), bd=0)
summary_text.pack(fill="x", padx=8, pady=8)

table_frame = tk.Frame(root, bg="#19171d")
table_frame.pack(fill="both", expand=True, padx=30, pady=10)

columns = ("Category", "Indicator Name", "Description", "Severity", "Framework", "IOE/IOC")
indicator_table = ttk.Treeview(table_frame, columns=columns, show="headings", height=10)

for col in columns:
    indicator_table.heading(col, text=col)

indicator_table.column("Category", width=160)
indicator_table.column("Indicator Name", width=220)
indicator_table.column("Description", width=520)
indicator_table.column("Severity", width=140)
indicator_table.column("Framework", width=260)
indicator_table.column("IOE/IOC", width=180)

indicator_table.tag_configure("high", background="#3b1022", foreground="#fecaca")
indicator_table.tag_configure("medium", background="#2e163f", foreground="#f5d0fe")
indicator_table.tag_configure("warning", background="#2f2a16", foreground="#fef08a")
indicator_table.tag_configure("informational", background="#111827", foreground="#bfdbfe")

indicator_table.bind("<Double-1>", on_indicator_click)
indicator_table.pack(fill="both", expand=True)

footer = tk.Label(
    root,
    text="SOCProbe Capstone Prototype | Purple-style threat indicator dashboard | Read-only assessment output",
    fg="#9ca3af",
    bg="#19171d",
    font=("Segoe UI", 9)
)
footer.pack(pady=6)

root.mainloop()