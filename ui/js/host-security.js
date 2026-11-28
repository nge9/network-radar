"use strict";

function hostAuditPanel() {
  const body = node("div","panel-body stack");
  body.append(node("p","help","Read the effective Windows firewall profiles. Existing network alerts appear below."));
  const output = node("div","stack");
  const run = button("Run security check",async ()=>{
    run.disabled = true;
    output.replaceChildren(empty("Reading Windows firewall policy…"));
    try {
      const response = await window.pywebview.api.host_security_audit();
      if (!response.ok) throw new Error(response.error);
      const {profiles,checks,updated} = response.data;
      output.replaceChildren(node("small","", "Checked " + stamp(updated)));
      if (profiles.length) output.append(table(["Firewall profile","Enabled","Default inbound","Default outbound"],
        profiles.map((profile)=>[profile.name,profile.enabled,profile.inbound,profile.outbound])));
      for (const check of checks) {
        const row = node("article","event");
        row.append(node("h3","warning",check.title),node("p","",check.detail),node("p","",check.action));
        output.append(row);
      }
      if (profiles.length && !checks.length) output.append(node("p","help","No disabled profiles or permissive inbound defaults were reported by these checks."));
    } catch (error) { output.replaceChildren(empty(error.message)); }
    finally { run.disabled = false; }
  },"primary");
  body.append(run,output);
  return panel("Windows firewall security check",body);
}

function hostConnectionsPage() {
  const section = node("div","stack");
  const body = node("div","panel-body");
  const controls = node("div","toolbar");
  const query = search("Search process, address, PID or port");
  const filter = select([["all","All sockets"],["remote","Remote endpoints"],["listen","TCP listeners"],
    ["udp","UDP sockets"]],"all","Socket filter");
  const info = node("p","help","Windows reports open sockets. Short-lived traffic may be missed. URLs, DNS names, and request contents are outside this view.");
  const status = node("p","help","Refresh to read a snapshot or start live updates.");
  const results = node("div");
  let current, timer, busy = false;
  function address(value) {
    if (!value) return "—";
    return (value.ip.includes(":") ? "["+value.ip+"]" : value.ip) + ":" + value.port;
  }
  function draw() {
    if (!current) return;
    const text = query.value.trim().toLowerCase();
    const rows = current.rows.filter((row)=>({
      all:true, remote:Boolean(row.remote), listen:row.state === "LISTEN", udp:row.protocol === "UDP",
    }[filter.value]) && [row.process,row.pid,row.protocol,row.family,row.state,row.remote_scope,
      address(row.local),address(row.remote)].join(" ").toLowerCase().includes(text));
    const visible = rows.slice(0,500);
    status.textContent = stamp(current.updated) + " · " + rows.length + " matching of " + current.total +
      " host sockets" + (rows.length > visible.length ? " · Showing first " + visible.length : "");
    results.replaceChildren(table(["Protocol","Local endpoint","Remote endpoint","State","Process","PID","Remote address"],
      visible.map((row)=>[row.protocol+" "+row.family,address(row.local),address(row.remote),row.state,row.process,row.pid,row.remote_scope]),
      "No sockets match this view."));
  }
  async function refreshConnections() {
    if (busy) return;
    busy = true;
    try {
      const response = await window.pywebview.api.host_connections();
      if (!response.ok) throw new Error(response.error);
      current = response.data;
      draw();
    } catch (error) { status.textContent = error.message; }
    finally { busy = false; }
  }
  const refresh = button("Refresh",refreshConnections,"primary");
  const live = button("Start live view",()=>{
    if (timer) {
      clearInterval(timer);
      timer = null;
      live.textContent = "Start live view";
    } else {
      refreshConnections();
      timer = setInterval(refreshConnections,5000);
      live.textContent = "Stop live view";
    }
  });
  query.oninput = filter.onchange = draw;
  controls.append(query,filter,refresh,live);
  body.append(info,controls,status,results);
  section.append(panel("Windows host socket activity",body));
  app.cleanups.push(()=>clearInterval(timer));
  return section;
}
