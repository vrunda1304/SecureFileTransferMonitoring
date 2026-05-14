from datetime import datetime

def log_event(event_type, path):

    timestamp = datetime.now()

    log_message = f"{timestamp} | {event_type} | {path}"

    print(log_message)

    with open("logs/activity.log", "a") as file:
        file.write(log_message + "\n")