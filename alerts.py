def generate_alert(message):
    print(f"[ALERT] {message}")

    with open("logs/alerts.log", "a") as file:
        file.write(message + "\n")