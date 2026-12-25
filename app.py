
from flask import Flask, render_template, redirect, url_for, flash
from modules.event_logger import log_event, get_recent_events

from modules.process_monitor import get_running_processes
from modules.threat_detection import analyze_all_processes
from modules.startup_monitor import get_startup_entries

from modules.file_monitor import create_baseline, scan_files
from modules.security_analyzer import (
    analyze_security_events,
    record_security_alerts
)


app = Flask(__name__)
app.secret_key = "keyguard-development-key"


@app.route('/')
def dashboard():

    # Process monitoring
    processes = get_running_processes()
    analyzed_processes = analyze_all_processes(processes)

    total_processes = len(analyzed_processes)

    high_risk = sum(
        1 for p in analyzed_processes
        if p["risk_level"] == "High"
    )

    medium_risk = sum(
        1 for p in analyzed_processes
        if p["risk_level"] == "Medium"
    )

    low_risk = sum(
        1 for p in analyzed_processes
        if p["risk_level"] == "Low"
    )

    # Startup monitoring
    startup_entries = get_startup_entries()

    # Centralized security analysis
    security_alerts = analyze_security_events(
    analyzed_processes,
    startup_entries
)

    record_security_alerts(security_alerts)

    # File integrity monitoring
    file_results = scan_files()

    file_counts = {
        "New": 0,
        "Modified": 0,
        "Deleted": 0,
        "Unchanged": 0
    }

    for result in file_results:
        if result["status"] in file_counts:
            file_counts[result["status"]] += 1

    
    recent_events = get_recent_events()

    return render_template(
        'index.html',
        processes=analyzed_processes,
        total_processes=total_processes,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk,
        startup_entries=startup_entries,
        file_results=file_results,
        file_counts=file_counts,
        recent_events=recent_events,
        security_alerts=security_alerts
    )


@app.route('/create-baseline', methods=['POST'])
def baseline():

    count = create_baseline()

    log_event(
    "Baseline Created",
    "Info",
    f"File integrity baseline created for {count} files."
)

    flash(
        f"Baseline created successfully for {count} files.",
        "success"
    )

    return redirect(url_for('dashboard'))



@app.route('/scan-files', methods=['POST'])
def scan():

    results = scan_files()

    modified = sum(
        1 for item in results
        if item["status"] == "Modified"
    )

    new = sum(
        1 for item in results
        if item["status"] == "New"
    )

    deleted = sum(
        1 for item in results
        if item["status"] == "Deleted"
    )

    # Record detected file changes
    for item in results:

        if item["status"] == "Modified":
            log_event(
                "File Modified",
                "High",
                f"File modified: {item['file']}"
            )

        elif item["status"] == "Deleted":
            log_event(
                "File Deleted",
                "High",
                f"File deleted: {item['file']}"
            )

        elif item["status"] == "New":
            log_event(
                "New File Detected",
                "Medium",
                f"New file detected: {item['file']}"
            )

    flash(
        f"Scan completed. Modified: {modified}, "
        f"New: {new}, Deleted: {deleted}.",
        "success"
    )

    return redirect(url_for('dashboard'))


if __name__ == '__main__':

    app.run(
        host='127.0.0.1',
        port=5000,
        debug=False
    )
