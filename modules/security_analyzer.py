
from modules.event_logger import log_event_throttled


def analyze_security_events(processes, startup_entries):

    alerts = []

    # Analyze running processes
    for process in processes:

        if process["risk_level"] in ["Medium", "High"]:

            alerts.append({
                "type": "Suspicious Process",
                "name": process["name"],
                "risk": process["risk_level"],
                "score": process["risk_score"],
                "reasons": process["reasons"]
            })

    # Analyze startup entries
    for entry in startup_entries:

        if entry["risk_level"] in ["Medium", "High"]:

            alerts.append({
                "type": "Suspicious Startup Entry",
                "name": entry["name"],
                "risk": entry["risk_level"],
                "score": entry["risk_score"],
                "reasons": entry["reasons"]
            })

    return alerts


def record_security_alerts(alerts):

    for alert in alerts:

        description = (
            f"{alert['name']} | "
            f"Risk Score: {alert['score']} | "
            f"Reasons: {', '.join(alert['reasons'])}"
        )

        log_event_throttled(
            alert["type"],
            alert["risk"],
            description
        )
