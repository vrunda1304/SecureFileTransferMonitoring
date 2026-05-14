import os

def generate_report():
    activity_log = "logs/activity.log"
    alert_log = "logs/alerts.log"
    report_file = "reports/final_report.txt"

    total_events = 0
    alerts = 0
    tampering = 0

    if os.path.exists(activity_log):
        with open(activity_log, "r") as file:
            lines = file.readlines()
            total_events = len(lines)

            for line in lines:
                if "HASH UPDATED" in line:
                    tampering += 1

    if os.path.exists(alert_log):
        with open(alert_log, "r") as file:
            alerts = len(file.readlines())

    with open(report_file, "w") as file:
        file.write("==== Secure File Monitoring Report ====\n\n")
        file.write(f"Total Events: {total_events}\n")
        file.write(f"Total Alerts: {alerts}\n")
        file.write(f"Tampering Events: {tampering}\n\n")

        file.write("Check logs/activity.log and logs/alerts.log for details.\n")

    print("✅ Report generated in reports/final_report.txt")


if __name__ == "__main__":
    generate_report()