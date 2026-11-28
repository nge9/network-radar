"use strict";
const pages = {
  dashboard:["Dashboard","◫","Local network visibility and defensive monitoring."],
  radar:["Live Radar","◉","Watch changes in your logical network layout."],
  map:["Geographic Map","◎","Review authorized host coordinates and shared public IP estimates."],
  devices:["Connected Devices","▦","Inspect observed devices, trust status, and identity evidence."],
  topology:["Network Topology","⌘","Explore observed interfaces and inferred network relationships."],
  alerts:["Security Alerts","◇","Review defensive alerts and the evidence behind each one."],
  connections:["Host Connections","⇄","Inspect Windows socket endpoints and the owning processes."],
  statistics:["Network Statistics","▥","Monitor host adapter counters and local response latency."],
  history:["Connection History","◷","Search device transitions and desktop notification records."],
  reports:["Reports","▤","Export inventory, scan summaries, and monitoring history."],
  settings:["Settings","⚙","Configure discovery, privacy, and desktop notifications."],
};
const app = {page:"dashboard",data:null,filters:{},refreshers:[],cleanups:[],timer:null,generation:0};
let toastTimer;
function toast(message,error=false) {
  clearTimeout(toastTimer);
  $("toast").textContent = message;
  $("toast").classList.toggle("error",error);
  toastTimer = setTimeout(() => { $("toast").textContent = ""; },4800);
}
async function perform(method,args=[],message) {
  try {
    const result = await window.pywebview.api[method](...args);
    if (!result.ok) { toast(result.error,true); return false; }
    if (message && result.data !== false) toast(message);
    await refresh(method === "save_settings" || method === "edit_device" || method === "acknowledge" || method === "clear_data");
    return true;
  } catch (error) {
    toast("Desktop service unavailable. " + error.message,true);
    return false;
  }
}
function navigate(page) {
  app.page = page;
  document.querySelectorAll(".nav").forEach((item) => {
    item.classList.toggle("active",item.dataset.page === page);
    if (item.dataset.page === page) item.setAttribute("aria-current","page");
    else item.removeAttribute("aria-current");
  });
  $("heading").textContent = $("path").textContent = pages[page][0];
  $("description").textContent = pages[page][2];
  document.querySelector("main").scrollTop = 0;
  if (app.data) render();
}
function navigation() {
  for (const [key,[name,icon]] of Object.entries(pages)) {
    if (key === "dashboard" || key === "alerts" || key === "settings") {
      $("navigation").append(node("div","nav-label",key === "dashboard" ? "NETWORK" : key === "alerts" ? "MONITORING" : "SYSTEM"));
    }
    const entry = node("button","nav");
    entry.type = "button";
    entry.title = name;
    entry.setAttribute("aria-label",name);
    entry.dataset.page = key;
    entry.append(node("span","nav-icon",icon),node("span","nav-name",name));
    entry.onclick = () => navigate(key);
    $("navigation").append(entry);
  }
}
function actionBar() {
  const actions = $("actions");
  const {mode,settings} = app.data;
  const next = mode === "running" ? "pause" : mode === "paused" ? "resume" : "start";
  if (actions.dataset.key === [mode,settings.authorized,app.page].join("|")) return;
  actions.dataset.key = [mode,settings.authorized,app.page].join("|");
  actions.replaceChildren();
  if (!settings.authorized) {
    if (app.page !== "settings") actions.append(button("Configure discovery",()=>navigate("settings"),"primary"));
  } else {
    actions.append(button("Refresh",()=>perform("control",["refresh"],"Discovery queued")));
    if (mode !== "stopped") actions.append(button("Stop",()=>perform("control",["stop"])));
    actions.append(button(next[0].toUpperCase()+next.slice(1),()=>perform("control",[next]),"primary"));
  }
}
function renderWindowStatus() {
  const {mode,adapter,error} = app.data;
  $("side-dot").classList.toggle("running",mode === "running");
  $("side-mode").textContent = mode === "running" ? "Monitoring active" : mode === "paused" ? "Monitoring paused" : "Monitoring stopped";
  $("side-adapter").textContent = adapter?.name || "No selected adapter";
  const status = $("top-state");
  status.className = "pill " + mode;
  status.replaceChildren(node("i"),document.createTextNode(" " + mode.toUpperCase()));
  $("system-error").hidden = !error;
  $("system-error").textContent = error || "";
  actionBar();
}
function metric(label,value,color="") {
  const item = node("div","metric");
  item.append(node("div","metric-label",label),node("div","metric-value "+color,value));
  return item;
}
function networkFacts() {
  const {adapter,wifi,wifi_error,scans,shared} = app.data;
  const scan = scans[0] || {};
  return facts({
    Adapter:adapter?.name, "Windows network profile":adapter?.profile, Connection:adapter?.connection, "Local IPv4":adapter?.ip,
    "Subnet mask":adapter?.mask, "Network range":adapter?.subnet, "Default gateway":adapter?.gateway,
    "Gateway state":scan.gateway_status, "Gateway MAC":scan.gateway_mac, DNS:adapter?.dns,
    "Public egress IP":shared?.ip, "Wi-Fi SSID":wifi.ssid, "Access point BSSID":wifi.bssid,
    "Signal quality":wifi.quality == null ? null : wifi.quality+"%", "Measured RSSI":wifi.rssi == null ? null : wifi.rssi+" dBm",
    "Filtered RSSI":wifi.filtered_rssi == null ? null : wifi.filtered_rssi+" dBm",
    "Estimated PC-to-AP distance":wifi.proximity_m == null ? null : "≈ "+wifi.proximity_m+" m (calibrated model)",
    "Wi-Fi availability":wifi_error, "Link speed":adapter?.speed, "Last scan":scan.ts ? stamp(scan.ts) : null,
  });
}
function panelBody() { return node("div","panel-body"); }
function liveBody(draw) {
  const body = panelBody();
  const update = () => body.replaceChildren(draw());
  update();
  app.refreshers.push(update);
  return body;
}
function alertRows(rows, compact=false) {
  if (!rows.length) return empty("No security alerts recorded.");
  const list=node("div");
  for (const alert of rows) {
    const item=node("article","event");
    const title=node("div","inline");
    title.append(node("h3","",alert.title),node("span","pill "+(alert.severity==="high"?"critical":"warning"),alert.severity));
    if (alert.active && !compact) title.append(button("Acknowledge",()=>perform("acknowledge",[alert.id],"Alert acknowledged")));
    item.append(title,node("small","",stamp(alert.ts)+" · "+display(alert.device)+(alert.active?" · Active":" · Acknowledged")),
      node("p","",alert.explanation));
    if (!compact) {
      const detail=node("details");
      detail.append(node("summary","","Evidence"),node("pre","",JSON.stringify(alert.evidence,null,2)));
      item.append(detail,node("p","","Recommended action · "+alert.action));
    }
    list.append(item);
  }
  return list;
}
function dashboard() {
  const section=node("div");
  const metrics=node("div","metrics");
  function updateMetrics() {
    const {devices,alerts,scans}=app.data;
    metrics.replaceChildren(metric("Discovered",devices.length,"cyan"),
      metric("Online",devices.filter((row)=>row.status==="online").length,"accent"),
      metric("Offline",devices.filter((row)=>row.status==="offline").length),
      metric("Unverified",devices.filter((row)=>row.status==="unverified").length),
      metric("Trusted",devices.filter((row)=>row.trusted).length,"accent"),
      metric("Untrusted",devices.filter((row)=>!row.trusted).length,"warning"),
      metric("Active alerts",alerts.filter((row)=>row.active).length,"critical"),
      metric("With location",devices.filter((row)=>row.location).length,"cyan"),
      metric("Avg. latency",scans[0]?.latency == null ? "—" : scans[0].latency+" ms"),
      metric("Gateway",scans[0]?.gateway_status === "Responsive" ? "Up" : "—"),
    );
  }
  updateMetrics();
  app.refreshers.push(updateMetrics);
  const row=node("div","grid-two");
  row.append(panel("Live radar",radar(true),button("Open radar",()=>navigate("radar"))),geographicMap(true));
  const graphs=node("div","grid-two");
  graphs.append(panel("Device connections",chart("connections")),panel("Recent security events",
    liveBody(()=>alertRows(app.data.alerts.slice(0,3),true)),button("View all",()=>navigate("alerts"))));
  const networkRow=node("div","grid-two");
  networkRow.append(panel("Network information",liveBody(networkFacts)),
    panel("Host adapter traffic per scan (bytes)",chart("traffic"),button("Statistics",()=>navigate("statistics"))));
  section.append(metrics,row,graphs,networkRow);
  return section;
}
function statistics() {
  const result=node("div","stack");
  const cards=node("div","grid-two grid-equal");
  const detail=liveBody(()=>{
    const scan=app.data.scans[0];
    const counters=scan?.counters || {};
    return facts({
      "Average ICMP response":scan?.latency == null ? null : scan.latency+" ms",
      "Observations in last scan":scan?.observed,"Bytes received":counters.bytes_recv,"Bytes sent":counters.bytes_sent,
      "Packets received":counters.packets_recv,"Packets sent":counters.packets_sent,
      "Receive errors":counters.errin,"Send errors":counters.errout,"Dropped incoming":counters.dropin,"Dropped outgoing":counters.dropout
    });
  });
  cards.append(panel("Selected interface",liveBody(networkFacts)),panel("Host-only adapter counters",detail));
  result.append(cards,panel("Host adapter traffic per scan (bytes)",chart("traffic")),panel("Device connections",chart("connections")));
  return result;
}
function logPage(alerts=false) {
  const wrap=node("div","stack");
  const bar=node("div","toolbar");
  const searchBox=search(alerts?"Search security alerts":"Search history");
  const filter=select(alerts?[["all","All alerts"],["active","Active"],["closed","Acknowledged"]]:
    [["history","Connection events"],["notifications","Desktop notifications"]],alerts?"all":"history","Record filter");
  const body=panelBody();
  let last, page = 0, request = 0, timer;
  const paging = node("div","form-actions");
  const previous = button("Previous",()=>{ if (page > 0) { page--; drawNotifications(); } });
  const next = button("Next",()=>{ page++; drawNotifications(); });
  const pageLabel = node("span","muted");
  paging.append(previous,pageLabel,next);
  async function drawNotifications() {
    const generation = ++request;
    try {
      const result = await window.pywebview.api.notifications(searchBox.value,page*100);
      if (generation !== request || !body.isConnected || filter.value !== "notifications") return;
      if (!result.ok) throw new Error(result.error);
      const rows = result.data.rows;
      body.replaceChildren(table(["Time","Type","Title","Details"],rows.map((row)=>
        [stamp(row.ts),row.kind,row.title,row.message])),paging);
      previous.disabled = page === 0;
      next.disabled = !result.data.next;
      pageLabel.textContent = "Page " + (page+1);
    } catch (error) { toast(error.message,true); }
  }
  function draw() {
    if (!alerts && filter.value === "notifications") { drawNotifications(); return; }
    request++;
    const query=searchBox.value.trim().toLowerCase();
    const source=alerts?app.data.alerts:app.data[filter.value];
    const rows=source.filter((item)=>JSON.stringify(item).toLowerCase().includes(query) &&
      (!alerts || filter.value==="all" || item.active===(filter.value==="active")));
    const signature=JSON.stringify([filter.value,rows]);
    if (signature === last) return;
    last=signature;
    if (alerts) body.replaceChildren(alertRows(rows));
    else body.replaceChildren(table(["Time","Event","Device","IPv4","Evidence"],
      rows.map((row)=>[stamp(row.ts),row.kind,row.label,row.ip,row.detail])));
  }
  searchBox.maxLength=160;
  searchBox.oninput=()=>{
    clearTimeout(timer);
    page=0;
    if (!alerts && filter.value==="notifications") timer=setTimeout(draw,180);
    else draw();
  };
  filter.onchange=()=>{ clearTimeout(timer); page=0; last=null; draw(); };
  app.cleanups.push(()=>{ clearTimeout(timer); request++; });
  bar.append(searchBox,filter);
  if (alerts) wrap.append(hostAuditPanel());
  wrap.append(bar,panel(alerts?"Alert timeline":"History records",body));
  draw();
  app.refreshers.push(()=>{ if (filter.value !== "notifications" || page === 0) draw(); });
  return wrap;
}
function reportsPage() {
  const body=panelBody();
  body.append(node("p","help","Reports include the selected network’s inventory, identity evidence, available location information, alerts, and scan history."));
  const [label,exclude]=check("Exclude addresses, identities, location, and free-form notes",true);
  body.append(label);
  const buttons=node("div","form-actions");
  for (const type of ["csv","json","html"]) buttons.append(button("Export "+type.toUpperCase(),()=>perform("download",[type,exclude.checked],"Report saved"),type==="json"?"primary":""));
  body.append(buttons);
  return panel("Export network report",body);
}
function render() {
  for (const cleanup of app.cleanups) cleanup();
  app.cleanups=[];
  app.refreshers=[];
  const routes={dashboard,radar:()=>panel("Logical device radar",radar()),map:()=>geographicMap(),devices:devicePage,
    topology,alerts:()=>logPage(true),connections:hostConnectionsPage,statistics,history:()=>logPage(),reports:reportsPage,settings:settingsPage};
  $("content").replaceChildren(routes[app.page]());
  renderWindowStatus();
}
async function refresh(force=false) {
  if (!window.pywebview?.api) return;
  const request=++app.generation;
  try {
    const result=await window.pywebview.api.snapshot();
    if (request!==app.generation) return;
    if (!result.ok) throw new Error(result.error);
    const old=app.data;
    app.data=result.data;
    if (!old || force
      || app.page==="settings" && JSON.stringify(old.adapters)!==JSON.stringify(app.data.adapters) && !$("content").contains(document.activeElement)) render();
    else {
      renderWindowStatus();
      for (const update of app.refreshers) update();
    }
  } catch(error) {
    $("system-error").hidden=false;
    $("system-error").textContent="Could not update from the desktop service. "+error.message;
  }
}
function configureResize() {
  const grip = $("resize-grip");
  let origin, pending, busy = false;
  async function send() {
    if (busy || !pending || !window.pywebview?.api) return;
    busy = true;
    const size = pending; pending = null;
    try { await window.pywebview.api.resize(...size); }
    catch (error) { toast(error.message,true); }
    finally { busy = false; if (pending) send(); }
  }
  grip.onpointerdown = (event) => {
    if (event.button !== 0) return;
    grip.setPointerCapture(event.pointerId);
    origin = [event.screenX,event.screenY,window.innerWidth,window.innerHeight];
  };
  grip.onpointermove = (event) => {
    if (!origin) return;
    pending = [origin[2]+event.screenX-origin[0],origin[3]+event.screenY-origin[1]].map(Math.round);
    send();
  };
  grip.onpointerup = grip.onpointercancel = () => { origin=null; };
  grip.onkeydown = (event) => {
    const moves = {ArrowLeft:[-24,0],ArrowRight:[24,0],ArrowUp:[0,-24],ArrowDown:[0,24]};
    if (!(event.key in moves)) return;
    event.preventDefault();
    const [dx,dy] = moves[event.key];
    pending=[window.innerWidth+dx,window.innerHeight+dy];
    send();
  };
}
function setup() {
  configureResize();
  navigation();
  navigate("dashboard");
  document.querySelectorAll("[data-window]").forEach((control)=>control.onclick=()=>perform("window",[control.dataset.window]));
  $("detail-close").onclick=()=>$("detail").close();
  document.addEventListener("dragover",(event)=>event.preventDefault());
  document.addEventListener("drop",(event)=>event.preventDefault());
  document.addEventListener("click",(event)=>{
    if (event.target.closest("a[href]")) event.preventDefault();
  });
  function connected() {
    if (app.timer) return;
    refresh();
    app.timer=setInterval(refresh,3000);
  }
  window.addEventListener("pywebviewready",connected);
  if (window.pywebview?.api) connected();
}
setup();
