"""Launch Network Radar as a native Windows window."""
import logging
from logging.handlers import RotatingFileHandler
import sys

from config import DATA, ROOT
from core.api import API
from core.database import Database
from core.device_identifier import load_oui
from core.monitor import Monitor
from core.notifications import Notifications
from core.scanner import Scanner


UI_HOST = "network-radar.invalid"
UI_URL = f"https://{UI_HOST}/index.html"
BOOTSTRAP = """<!doctype html><meta charset="utf-8"><title>Network Radar</title>
<body style="background:#091016;color:#e5f0f1;font:16px Segoe UI;padding:24px">Starting Network Radar…</body>"""


def mount_ui(window):
    """Map a private WebView2 HTTPS origin to bundled files without a socket."""
    if not window.events.loaded.wait(25):
        raise RuntimeError("WebView2 did not initialize.")
    from Microsoft.Web.WebView2.Core import CoreWebView2HostResourceAccessKind
    from System import Action

    native = window.native

    def mount():
        browser = native.webview.CoreWebView2
        browser.SetVirtualHostNameToFolderMapping(
            UI_HOST, str(ROOT / "ui"), CoreWebView2HostResourceAccessKind.DenyCors
        )

        def restrict_navigation(_sender, args):
            if str(args.Uri) != UI_URL:
                args.Cancel = True

        browser.NavigationStarting += restrict_navigation

    native.Invoke(Action(mount))
    window.load_url(UI_URL)


def main(on_window=None):
    if sys.platform != "win32":
        raise SystemExit("Network Radar requires Windows 10 or 11.")
    import pystray
    import webview
    from PIL import Image

    DATA.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[RotatingFileHandler(DATA / "network-radar.log", maxBytes=1_000_000,
                                                      backupCount=3, encoding="utf-8")])
    database = Database(DATA / "network-radar.sqlite")
    notifications = Notifications(database)
    try:
        oui = load_oui(ROOT / "data" / "oui.csv")
    except (OSError, ValueError, KeyError):
        logging.exception("Could not load local IEEE OUI lookup")
        oui = {}
    monitor = Monitor(database, Scanner(oui), notifications)
    api = API(database, monitor)
    icon_path = ROOT / "ui/assets/icons/network-radar.ico"
    window = webview.create_window(
        "Network Radar", html=BOOTSTRAP, js_api=api, width=1420, height=920,
        min_size=(780, 560), frameless=True, easy_drag=False, background_color="#0a1118",
    )
    api._window = window
    tray = pystray.Icon("network-radar", Image.open(icon_path).convert("RGBA"), "Network Radar",
                       menu=pystray.Menu(
                           pystray.MenuItem("Open Network Radar", lambda: (window.show(), window.restore()), default=True),
                           pystray.MenuItem("Quit", lambda: window.destroy()),
                       ))

    def start_tray():
        try:
            mount_ui(window)
        except Exception:
            logging.exception("Could not initialize the local desktop interface")
            window.load_html(BOOTSTRAP.replace(
                "Starting Network Radar…",
                "The desktop interface could not start. Check the WebView2 Evergreen Runtime and the Network Radar log.",
            ))
        notifications.tray = tray
        tray.run_detached()
        if on_window:
            on_window(window)

    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = False
    try:
        webview.start(start_tray, gui="edgechromium", debug=False, http_server=False, icon=str(icon_path))
    finally:
        tray.stop()
        monitor.close()
        logging.shutdown()


if __name__ == "__main__":
    main()
