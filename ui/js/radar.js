"use strict";
const SVG_NS = "http://www.w3.org/2000/svg";
function vector(tag, attrs = {}) {
  const item = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) item.setAttribute(key, value);
  return item;
}
function logicalPosition(device) {
  if (device.gateway) return [50,50];
  let hash = 2166136261;
  for (const letter of device.id) hash = Math.imul(hash ^ letter.charCodeAt(0), 16777619) >>> 0;
  const angle = (hash % 3600) * Math.PI / 1800;
  const radius = 17 + ((hash >>> 12) % 26);
  return [50 + radius * Math.cos(angle), 50 + radius * Math.sin(angle)];
}
function radar(preview = false) {
  const wrap = node("div");
  const view = node("div", "radar " + (preview ? "preview" : "large"));
  const dial = node("div", "radar-dial");
  const lines = vector("svg", {viewBox:"0 0 100 100",class:"radar-lines","aria-hidden":"true"});
  const middle = node("span", "radar-center", "GW");
  const markers = new Map();
  const legend = node("div", "legend");
  for (const [style, text] of [["trusted","Trusted"],["","Unknown"],["alert","Alert"],["new","New"],["offline","Offline"]]) {
    const item = node("span");
    item.append(node("i", style, "●"), document.createTextNode(text));
    legend.append(item);
  }
  function update(devices, filter = "all") {
    const alerts = new Set(app.data.alerts.filter((alert) => alert.active && alert.code !== "unknown").map((alert) => alert.device));
    const shown = devices.filter((device) => filter === "all" || filter === device.status || filter === "trusted" && device.trusted);
    const active = new Set(shown.map((device) => device.id));
    for (const [id, marker] of markers) {
      if (!active.has(id)) {
        marker.classList.add("removing");
        setTimeout(() => { if (marker.classList.contains("removing")) marker.remove(); }, 260);
        markers.delete(id);
      }
    }
    middle.hidden = shown.some((device) => device.gateway);
    lines.replaceChildren();
    for (const device of shown) {
      if (!preview && !device.gateway && shown.some((item) => item.gateway)) {
        const [x,y] = logicalPosition(device);
        lines.append(vector("line", {x1:50,y1:50,x2:x,y2:y}));
      }
      let marker = markers.get(device.id);
      const added = !marker;
      if (added) {
        marker = node("button");
        marker.type = "button";
        marker.onclick = () => showDevice(device.id);
        marker.append(node("span"));
        dial.append(marker);
        markers.set(device.id, marker);
      }
      const color = alerts.has(device.ip) ? "alert" : device.status === "offline" ? "offline" :
        device.trusted ? "trusted" : Date.now() - Date.parse(device.first_seen) < 120000 ? "new" : "";
      marker.className = "radar-node " + color + (device.gateway ? " gateway" : "") + (added ? " added" : "");
      const [x,y] = logicalPosition(device);
      marker.style.setProperty("--x", x + "%");
      marker.style.setProperty("--y", y + "%");
      marker.setAttribute("aria-label", deviceName(device));
      const signal = device.host ? app.data.wifi.rssi : null;
      marker.firstChild.textContent = deviceName(device) + (signal == null ? "" : " · AP " + signal + " dBm");
    }
  }
  dial.append(node("div","sweep"),lines,middle);
  view.append(dial,node("span","radar-label", "LOGICAL VIEW · NO PHYSICAL DISTANCE"));
  let filter;
  if (!preview) {
    const tools = node("div", "radar-tools toolbar");
    let zoom = 1;
    const adjust = (amount) => { zoom = Math.max(.6,Math.min(2,zoom+amount)); dial.style.setProperty("--zoom",zoom); };
    filter = select([["all","All devices"],["online","Online"],["offline","Offline"],["trusted","Trusted"]], "all", "Radar filter");
    filter.onchange = () => update(app.data.devices, filter.value);
    tools.append(filter,button("−",()=>adjust(-.15)),button("+",()=>adjust(.15)));
    view.append(tools);
  }
  wrap.append(view,legend);
  app.refreshers.push(() => update(app.data.devices, filter?.value));
  update(app.data.devices, filter?.value);
  return wrap;
}
function topology() {
  const section = node("div");
  const toolbar = node("div","toolbar");
  const query = search("Find topology nodes");
  const view = node("div","topology");
  const layer = node("div","topology-layer");
  const edges = vector("svg",{viewBox:"0 0 100 100",preserveAspectRatio:"none","aria-hidden":"true"});
  const positions = new Map(), markers = new Map();
  let x = 0, y = 0, scale = 1, drag;
  function transform() { layer.style.transform = "translate(" + x + "px," + y + "px) scale(" + scale + ")"; }
  function zoom(amount) { scale = Math.max(.4,Math.min(3,scale+amount)); transform(); }
  view.addEventListener("wheel", (event) => { event.preventDefault(); zoom(event.deltaY > 0 ? -.1 : .1); }, {passive:false});
  function start(event, id) {
    if (event.button !== 0) return;
    drag = {id,startX:event.clientX,startY:event.clientY,x,y,moved:false,
      position:id ? [...positions.get(id)] : null};
  }
  view.onpointerdown = (event) => { if (!event.target.closest(".node")) start(event,null); };
  view.onpointermove = (event) => {
    if (!drag) return;
    const dx = event.clientX-drag.startX, dy = event.clientY-drag.startY;
    if (Math.abs(dx)+Math.abs(dy)>4) { drag.moved = true; if (!view.hasPointerCapture(event.pointerId)) view.setPointerCapture(event.pointerId); }
    if (!drag.moved) return;
    if (drag.id) {
      positions.set(drag.id,[drag.position[0]+dx/view.clientWidth/scale*100,drag.position[1]+dy/view.clientHeight/scale*100]);
      update();
    } else { x=drag.x+dx; y=drag.y+dy; transform(); }
  };
  view.onpointerup = view.onpointercancel = () => { setTimeout(() => { drag = null; },0); };
  function update() {
    const devices = app.data.devices.filter((row) => deviceMatches(row,query.value));
    const gateway = devices.find((row) => row.gateway);
    const visible = new Set(devices.map((row)=>row.id));
    for (const [id, marker] of markers) if (!visible.has(id)) { marker.remove(); markers.delete(id); }
    edges.replaceChildren();
    for (const device of devices) {
      if (!positions.has(device.id)) positions.set(device.id, logicalPosition(device));
      const [left,top] = positions.get(device.id);
      let marker = markers.get(device.id);
      if (!marker) {
        marker = node("button","node");
        marker.type = "button";
        marker.onpointerdown = (event) => start(event,device.id);
        marker.onclick = () => { if (!drag?.moved) showDevice(device.id); };
        markers.set(device.id,marker);
        layer.append(marker);
      }
      marker.classList.toggle("offline",device.status === "offline");
      marker.style.left = left + "%";
      marker.style.top = top + "%";
      marker.title = deviceName(device) + " · " + device.category + " · " + device.status;
      marker.textContent = deviceIcon(device) + " " + deviceName(device);
      if (gateway && device.id !== gateway.id) {
        const [gx,gy] = positions.get(gateway.id) || [50,50];
        edges.append(vector("line",{x1:gx,y1:gy,x2:left,y2:top,class:device.host ? "" : "inferred"}));
      }
    }
  }
  query.oninput = update;
  toolbar.append(query,button("−",()=>zoom(-.2)),button("+",()=>zoom(.2)),button("Reset view",()=>{
    positions.clear(); x=0;y=0;scale=1;transform();update();
  }));
  layer.append(edges);
  view.append(layer);
  section.append(toolbar,panel("Logical network relationships",view),node("div","map-note",
    "Solid line: Windows default route. Dashed line: inferred local subnet association. Drag nodes or the canvas to rearrange the view."));
  update();
  app.refreshers.push(update);
  return section;
}
