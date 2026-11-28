"""Exercise the locally loaded desktop and its actual WebView2 bridge."""
import socket
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main as desktop  # noqa: E402
from core.host_security import audit, connections  # noqa: E402
from core.network import interfaces, neighbors, ping  # noqa: E402

failure = []


def check(window):
    try:
        deadline = time.monotonic() + 45
        if not window.events.loaded.wait(timeout=35):
            raise RuntimeError("The desktop window did not load.")
        while time.monotonic() < deadline:
            result = window.evaluate_js("""
                JSON.stringify({
                    protocol: location.protocol,
                    title: document.title,
                    nav: document.querySelectorAll('#navigation button').length,
                    metrics: Boolean(document.querySelector('#content .metrics')),
                    map: Boolean(document.querySelector('.leaflet-control-zoom-in')),
                    error: document.querySelector('#system-error')?.textContent,
                    platform: window.pywebview?.platform,
                    webMessages: typeof window.chrome?.webview?.postMessage,
                    methods: Object.keys(window.pywebview?.api || {}),
                    mapLibrary: typeof L
                })
            """)
            if result and '"webMessages":"function"' in result and '"metrics":true' in result and '"map":true' in result and '"nav":11' in result:
                return
            time.sleep(0.3)
        raise RuntimeError(f"The dashboard failed to render through the native bridge: {result}")
    except Exception as exc:
        failure.append(exc)
    finally:
        window.destroy()


if __name__ == "__main__":
    adapters = interfaces()
    if adapters:
        neighbors(adapters[0])
    if not ping("127.0.0.1", "127.0.0.1")[0]:
        raise RuntimeError("Windows ICMP loopback failed.")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        if not any(row["state"] == "LISTEN" and row["local"]["port"] == port for row in connections()["rows"]):
            raise RuntimeError("Windows did not report the local test listener.")
    policy = audit(adapters[0] if adapters else None)
    if not policy["profiles"] and not policy["checks"]:
        raise RuntimeError("The firewall audit returned neither policy nor an availability status.")
    with tempfile.TemporaryDirectory() as folder:
        desktop.DATA = Path(folder)
        desktop.main(check)
    if failure:
        raise failure[0]
    print("Windows desktop, local assets, and PyWebView bridge rendered successfully.")
