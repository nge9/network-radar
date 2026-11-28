# Network Radar

Network Radar is a Python desktop application for Windows 10 and 11. It opens its bundled HTML interface in a native PyWebView window using Microsoft Edge WebView2. The core application loads from local files and runs without an external browser or a web server.

## Install and launch

Use 64-bit Python 3.12 on Windows 10 or 11. Install the [Microsoft Edge WebView2 Evergreen Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) if Windows does not already have it. This source distribution includes no installer or executable.

From PowerShell in the project directory:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

With that environment activated, the equivalent commands are `pip install -r requirements.txt` and `python main.py`.

## Discover and monitor

1. Open **Settings**, select an active IPv4 adapter or automatic default-route selection, and confirm you are authorized to administer the network. Save settings.
2. Click **Start** for continuous monitoring or **Refresh** for a single pass. Approval is session-scoped. If the adapter, subnet or Windows network profile changes, authorize the new selection before resuming.
3. Discovery begins with the Windows neighbor table. Enable **ICMP** to refresh reachability and progressively visit the subnet. The subnet comes from Windows, and the scan rate and address budget are adjustable. The app attempts reverse DNS for a small number of responsive addresses per scan. A NetBIOS query may run when DNS yields no name.
4. Enable **mDNS** to browse selected advertised printer, media, workstation, and home-automation service types on the selected interface.
5. Open **Connected Devices** to inspect a device, edit its name, icon, group and notes, mark it trusted, or add it to the watchlist.
6. Use **Pause**, **Resume**, or **Stop** in any main view. Minimized windows continue monitoring. The tray opens or quits the app. The title bar moves the window, and the bottom-right grip resizes it.

A Windows ARP cache entry can be stale. Network Radar keeps observed-but-unverified entries distinct from devices with recent response evidence. Offline means several observations passed without renewed reachability evidence. Device sleep, filtering, and a long scan rotation can cause this state. A duplicate-IP alert describes conflicting observations within the scan window. It cannot determine whether both devices were active simultaneously. Unknown identities and traffic bursts are observations, and alerts include evidence and a defensive response.

Traffic counters describe the selected PC adapter only. Physical router ports, other devices’ Wi-Fi measurements, platform or model data, and router-managed blocking require telemetry or router APIs this build does not have. IPv6, raw packet capture, and router-specific management integrations are outside this implementation. Npcap and elevation are unnecessary for the usual collection methods. Network policies may limit Windows queries, name resolution, and multicast.

### Firewall check and host connections

In **Security Alerts**, choose **Run security check** to read effective Windows firewall profiles and flag disabled profiles or explicitly permissive inbound defaults for review. Profile defaults can be overridden by specific rules, and disabled profiles may be inactive. The check leaves Windows firewall settings untouched.

Open **Host Connections** for a snapshot of Windows TCP and UDP sockets, or start a live view that refreshes every five seconds while you are on that page. You can filter by process, address, PID, port, listeners, remote endpoints, or UDP. The view shows the entire Windows host, regardless of which adapter is selected for local discovery. Windows may hide owning process names, UDP often has no reported remote endpoint, and short-lived connections can pass between samples. The app does not capture packets, URLs, DNS query names, credentials, or request contents. Socket snapshots are held in memory and excluded from history and reports.

### Optional manufacturer lookup

Download the [IEEE public OUI CSV](https://standards-oui.ieee.org/oui/oui.csv) as `data/oui.csv` and restart to look up registered 24-bit prefixes offline. An OUI identifies the registered organization, and device retail branding may differ. Locally administered or unmatched addresses have an unavailable manufacturer. The app never downloads this file automatically.

## Geographic and logical views

- **Geographic Map** displays an offline Natural Earth land layer. In Settings, opt into OpenStreetMap tiles for street-level context. A tile request reveals the map viewport to the provider. The app maintains map attribution.
- **Public IP estimate** is opt-in and uses `https://ipwho.is/` for the PC’s observed internet egress. The provider receives the request IP. A VPN or system route can determine this egress even when monitoring another adapter. Network Radar groups devices on one shared marker and displays the estimate as network-level information. The provider does not return an accuracy radius.
- **Locate this PC** uses Windows Location Services. Enable Windows location access for desktop apps and explicitly request a reading in the app. Windows supplies the coordinates and reported accuracy. Network Radar displays the result only for the host. Clear the reading in Settings.
- **Wi-Fi proximity** concerns the PC’s currently associated access point. The app shows reported RSSI where available. After at least three stable measurements, it estimates PC-to-AP distance with a median signal filter and a configurable path-loss model. Calibrate RSSI at a known one-meter distance and set a suitable exponent. Walls, interference, antennas, and hardware reporting can materially change the estimate.
- **Live Radar** and **Network Topology** use logical layouts. The solid topology edge represents the host’s configured default route. Dashed edges represent inferred associations with the local network.

### Optional consented device positions

The standalone page in `location-sharing/` can be opened independently by the device owner. The core desktop app never serves the page. Use a browser that grants geolocation to local files or a trusted HTTPS origin that you administer. The page requires an explicit action and browser permission for one reading. It does not send the reading anywhere. The owner may copy and share the resulting record through a channel of their choice. **Stop and clear** discards the page’s copy and any pending reading. Copies the owner has already sent can be removed in the receiving desktop app.

Enable manual import in **Settings** and paste the record into the identified device’s detail panel. Network Radar records the browser measurement and labels the device association as declared by the operator. Records are held in memory, expire 30 minutes after capture, and can be removed immediately in the device panel. Disabling manual import clears all imported readings.

## History, reports and privacy

SQLite and rotating logs live in `%LOCALAPPDATA%\Network Radar` under the current Windows profile. Data access follows that profile’s filesystem permissions. Scan and event history includes observations, status and configuration changes, alerts, and enabled notification messages. The connection and alert views show a recent window, while exports include retained records for the selected network. Notification history is searchable and paginated across all retained entries. Windows may suppress toasts based on notification settings or Focus Assist.

**Reports** exports CSV, JSON, and self-contained HTML using the Windows save dialog. Sensitive fields are excluded by default. Uncheck redaction only if you intend to include addresses, names, notes and any current location measurements. A SQLite backup is a full copy of persisted data. Precise location readings are never written to SQLite. Network Radar sends no telemetry. Network access is limited to enabled discovery mechanisms and optional providers documented above.

Use **Settings** to set retention, back up the database, or delete history and optionally the inventory. Deletion stops monitoring and clears session location readings. Previously exported reports, backups and diagnostic logs are separate files.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Window fails to open | Confirm WebView2 Evergreen Runtime and 64-bit Python 3.12 are installed. Review the log in the Windows profile data directory. |
| Adapter list is empty | Verify an IPv4 address with `Get-NetIPConfiguration`. Enable the intended Ethernet or Wi-Fi adapter in Windows. |
| Only a few devices are visible | Enable bounded ICMP and mDNS where authorized. Check endpoint firewalls, guest Wi-Fi isolation, VLAN segmentation, and the subnet range. |
| Wi-Fi details are unavailable | Confirm the selected adapter uses Wi-Fi. Some Windows versions require location permission for access-point details. |
| Broadcast name or manufacturer is blank | Names may be unavailable on devices without DNS, NetBIOS, or supported service advertisements. Install the optional OUI dataset for registered-prefix lookups. |
| Public IP estimate or street tiles are unavailable | Check the corresponding opt-in and service connectivity. The offline land layer remains available. |
| Desktop notification is missing | Check Windows notifications, Focus Assist, and the app’s per-event settings. Check notification history for the recorded entry. |

## Development

`main.py` is the native desktop entry point. The Python modules in `core/` handle Windows collection, device identity, monitoring, storage, geography, reports, and the bridge. `ui/` contains editable HTML, CSS, and JavaScript. The application bundles Leaflet 1.9.4, Leaflet.markercluster 1.5.3, Chart.js 4.4.8, and Natural Earth 1:110m land geometry. Vendor licenses are in `ui/assets/vendor/`.

```powershell
python -m unittest discover -s tests -v
python -m compileall -q main.py config.py core
```
