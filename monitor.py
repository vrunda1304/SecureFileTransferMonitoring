from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import time
import os

from logger import log_event
from alerts import generate_alert
from config import SENSITIVE_EXTENSIONS, SENSITIVE_KEYWORDS
from hashing import calculate_hash

MONITOR_PATH = "monitored_folder"

file_hashes = {}

class MonitorHandler(FileSystemEventHandler):

    def check_sensitive(self, path):
        filename = os.path.basename(path).lower()

        for ext in SENSITIVE_EXTENSIONS:
            if filename.endswith(ext):
                return True

        for keyword in SENSITIVE_KEYWORDS:
            if keyword in filename:
                return True

        return False

    def on_created(self, event):
        if event.is_directory:
            return

        log_event("CREATED", event.src_path)

        file_hash = calculate_hash(event.src_path)
        if file_hash:
            file_hashes[event.src_path] = file_hash
            log_event("HASH", f"{event.src_path} | SHA256: {file_hash}")

        if self.check_sensitive(event.src_path):
            generate_alert(f"Sensitive file created: {event.src_path}")

    def on_modified(self, event):
        if event.is_directory:
            return

        time.sleep(0.5)

        log_event("MODIFIED", event.src_path)

        new_hash = calculate_hash(event.src_path)

        if new_hash:
            old_hash = file_hashes.get(event.src_path)

            if old_hash and old_hash != new_hash:
                generate_alert(f"File tampering detected: {event.src_path}")

            file_hashes[event.src_path] = new_hash
            log_event("HASH UPDATED", f"{event.src_path} | SHA256: {new_hash}")

    def on_deleted(self, event):
        if event.is_directory:
            return

        log_event("DELETED", event.src_path)

        if event.src_path in file_hashes:
            del file_hashes[event.src_path]

    def on_moved(self, event):
        if event.is_directory:
            return

        log_event("MOVED", f"{event.src_path} -> {event.dest_path}")

        if event.src_path in file_hashes:
            file_hashes[event.dest_path] = file_hashes.pop(event.src_path)

        file_hash = calculate_hash(event.dest_path)
        if file_hash:
            file_hashes[event.dest_path] = file_hash
            log_event("HASH", f"{event.dest_path} | SHA256: {file_hash}")

        if self.check_sensitive(event.dest_path):
            generate_alert(f"Sensitive file moved: {event.dest_path}")


observer = Observer()
event_handler = MonitorHandler()

observer.schedule(event_handler, MONITOR_PATH, recursive=True)
observer.start()

print("Monitoring Started...")

try:
    while True:
        time.sleep(1)

except KeyboardInterrupt:
    observer.stop()

observer.join()