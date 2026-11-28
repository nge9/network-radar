"""Record notifications regardless of Windows notification availability."""
import logging


class Notifications:
    def __init__(self, database):
        self.database = database
        self.tray = None

    def send(self, settings, messages):
        for kind, title, message in messages:
            if not settings["notifications"][kind]:
                continue
            self.database.record_notification(kind, title, message)
            if self.tray and self.tray.HAS_NOTIFICATION:
                try:
                    self.tray.notify(f"{title} · {message}" if message else title, "Network Radar")
                except Exception:
                    logging.exception("Desktop notification could not be displayed")
