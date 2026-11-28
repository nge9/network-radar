"use strict";
const $ = (id) => document.getElementById(id);
function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined && text !== null) element.textContent = text;
  return element;
}
function button(text, action, style = "") {
  const control = node("button", "button " + style, text);
  control.type = "button";
  control.addEventListener("click", action);
  return control;
}
function panel(title, body, action) {
  const section = node("section", "panel");
  const header = node("header", "panel-header");
  header.append(node("h2", "", title));
  if (action) header.append(action);
  section.append(header, body);
  return section;
}
function empty(text) { return node("div", "empty", text); }
function statePill(value) { return node("span", "pill " + value, value); }
function stamp(value) { return value ? new Date(value).toLocaleString() : "Unavailable"; }
function display(value) {
  if (value === null || value === undefined || value === "") return "Unavailable";
  return Array.isArray(value) ? value.join(", ") || "Unavailable" : String(value);
}
function facts(values) {
  const list = node("dl", "facts");
  for (const [key, value] of Object.entries(values)) {
    list.append(node("dt", "", key), node("dd", value == null || value === "" ? "unknown" : "", display(value)));
  }
  return list;
}
function table(headers, rows, message = "No records found.") {
  if (!rows.length) return empty(message);
  const wrap = node("div", "table-wrap");
  const grid = node("table");
  const heading = grid.createTHead().insertRow();
  for (const name of headers) heading.append(node("th", "", name));
  const body = grid.createTBody();
  for (const row of rows) {
    const line = body.insertRow();
    for (const value of row) {
      const cell = line.insertCell();
      if (value instanceof Node) cell.append(value);
      else cell.textContent = display(value);
    }
  }
  wrap.append(grid);
  return wrap;
}
function deviceName(device) {
  return device.label || device.hostname || (device.gateway ? "Default gateway" : device.ip);
}
function deviceIcon(device) {
  const icons = {computer:"▣", phone:"▯", router:"⌁", printer:"▤", iot:"◇"};
  return icons[device.icon] || ({Router:"⌁", Computer:"▣", Printer:"▤", "IoT device":"◇", "Media device":"▷"}[device.category] || "◈");
}
function deviceMatches(device, query) {
  const text = [deviceName(device), device.ip, device.mac, device.manufacturer, device.category, device.group, device.notes].join(" ").toLowerCase();
  return text.includes(query.trim().toLowerCase());
}
function search(label) {
  const input = node("input");
  input.type = "search";
  input.placeholder = label;
  input.setAttribute("aria-label", label);
  return input;
}
function select(values, current, label) {
  const control = node("select");
  if (label) control.setAttribute("aria-label", label);
  for (const [value, text] of values) {
    const option = node("option", "", text);
    option.value = value;
    control.append(option);
  }
  control.value = current;
  return control;
}
function field(label, input) {
  const item = node("label", "field");
  item.append(node("span", "", label), input);
  return item;
}
function check(label, checked) {
  const item = node("label", "check");
  const input = node("input");
  input.type = "checkbox";
  input.checked = checked;
  item.append(input, document.createTextNode(label));
  return [item, input];
}
function textField(value, limit, multiline = false) {
  const input = node(multiline ? "textarea" : "input");
  input.value = value || "";
  input.maxLength = limit;
  return input;
}
function locationFacts(location) {
  return facts(location ? {
    Source: location.source, Status: location.kind, Latitude: location.lat.toFixed(6),
    Longitude: location.lon.toFixed(6), "Accuracy radius": location.accuracy == null ? null : location.accuracy + " m",
    Confidence: location.confidence, Updated: stamp(location.updated), Country: location.country, Region: location.region,
    City: location.city, ISP: location.isp, "Public IP": location.ip,
  } : {Status:"Unavailable"});
}
function showDevice(id) {
  const data = app.data;
  const row = data.devices.find((device) => device.id === id);
  if (!row) return;
  $("detail-title").textContent = deviceName(row);
  const body = $("detail-body");
  const identity = node("section");
  const wifi = row.host ? data.wifi : {};
  identity.append(node("h3", "", "Identity & connectivity"), facts({
    IPv4: row.ip, MAC: row.mac, Hostname: row.hostname, "Hostname source": row.hostname_source,
    Manufacturer: row.manufacturer, Category: row.category, "Category evidence": row.category_source,
    "Estimated model": row.model, "Operating system": row.os, Connection: row.connection,
    "Access point": wifi.ssid, BSSID: wifi.bssid, Signal: wifi.rssi == null ? null : wifi.rssi + " dBm",
    "Last scan latency": row.latency == null ? null : row.latency + " ms",
    Status: row.status, Confidence: row.confidence, Observation: row.source,
    "ARP state": row.neighbor_state, "First observed": stamp(row.first_seen),
    "Last observed": stamp(row.last_observed), "Last responsive": stamp(row.last_seen),
  }));
  const location = node("section");
  location.append(node("h3", "", "Geographic information"), locationFacts(row.location));
  if (!row.host && data.settings.consented_sharing) {
    const input = textField("",1500,true);
    const controls = node("div","form-actions");
    location.append(node("p","help","Only import a record from the device owner after they explicitly agree to share it."));
    location.append(field("Consented location record",input),controls);
    controls.append(button("Import location",async ()=>{
      if (await perform("device_location",[id,"import",input.value],"Consented position imported")) showDevice(id);
    }),button("Remove shared position",async ()=>{
      if (await perform("device_location",[id,"clear"],"Shared position removed")) showDevice(id);
    }));
  }
  const management = node("section");
  const form = node("div", "form-grid");
  const label = textField(row.label, 80), group = textField(row.group, 80), notes = textField(row.notes, 4000, true);
  const icon = select([["","Automatic"],["computer","Computer"],["phone","Phone"],["router","Router"],
    ["printer","Printer"],["iot","IoT device"]], row.icon || "", "Device icon");
  const [trustedLabel, trusted] = check("Trusted device", row.trusted);
  const [watchLabel, watch] = check("Watchlist", row.watch);
  const note = field("Notes", notes);
  note.classList.add("wide");
  form.append(field("Custom name",label),field("Group",group),field("Device icon",icon),node("div"),trustedLabel,watchLabel,note);
  management.append(node("h3", "", "Device management"), form);
  const controls = node("div", "form-actions");
  controls.append(button("Save device", async () => {
    const saved = await perform("edit_device", [id, {label:label.value,group:group.value,notes:notes.value,
      icon:icon.value,trusted:trusted.checked,watch:watch.checked}], "Device updated");
    if (saved && $("detail").open) showDevice(id);
  }, "primary"), button("Refresh discovery", () => perform("control", ["refresh"], "Discovery queued")));
  management.append(controls);
  const history = node("section");
  history.append(node("h3", "", "Recent connection history"), table(["Time","Event","Evidence"],
    data.history.filter((event) => event.device === id).slice(0, 12).map((event) => [stamp(event.ts),event.kind,event.detail])));
  body.replaceChildren(identity, location, management, history);
  if (!$("detail").open) $("detail").showModal();
}
function devicePage() {
  const section = node("div");
  const controls = node("div", "toolbar");
  const query = search("Search devices");
  query.value = app.filters.deviceQuery || "";
  const status = select([["all","All devices"],["online","Online"],["offline","Offline"],["unverified","Unverified"],
    ["trusted","Trusted"],["unknown","Untrusted"],["watch","Watchlist"]], app.filters.deviceStatus || "all", "Device filter");
  const order = select([["name","Sort by name"],["ip","Sort by IPv4"],["recent","Last observed"]], app.filters.deviceOrder || "name", "Sort devices");
  const list = node("div", "panel");
  let previous;
  function update() {
    app.filters.deviceQuery = query.value; app.filters.deviceStatus = status.value; app.filters.deviceOrder = order.value;
    const rows = app.data.devices.filter((row) => deviceMatches(row, query.value) && ({
      all:true, trusted:row.trusted, unknown:!row.trusted, watch:row.watch, [row.status]:true
    }[status.value]));
    rows.sort((a, b) => order.value === "recent" ? b.last_observed.localeCompare(a.last_observed) :
      order.value === "ip" ? a.ip.localeCompare(b.ip, undefined, {numeric:true}) : deviceName(a).localeCompare(deviceName(b)));
    const signature = JSON.stringify(rows);
    if (signature === previous) return;
    previous = signature;
    list.replaceChildren(table(["Device","IPv4","MAC","Status","Trust","Group","Confidence"], rows.map((row) => {
      const name = node("button", "text-button", deviceIcon(row) + "  " + deviceName(row));
      name.addEventListener("click", () => showDevice(row.id));
      return [name, row.ip, row.mac, statePill(row.status), row.trusted ? "Trusted" : "Untrusted", row.group, row.confidence];
    }), "No devices match this view. Start an authorized discovery scan to populate the inventory."));
  }
  query.oninput = status.onchange = order.onchange = update;
  controls.append(query,status,order);
  section.append(controls,list);
  app.refreshers.push(update);
  update();
  return section;
}
