"use strict";
function settingsPage() {
  const wrap = node("div","stack");
  const form = node("div","panel-body");
  const grid = node("div","form-grid");
  const settings = app.data.settings;
  const adapters = [["","Automatic default route"],...app.data.adapters.map((item)=>[item.id,item.name + " · " + item.ip])];
  if (settings.adapter && !adapters.some(([id])=>id === settings.adapter)) adapters.push([settings.adapter,"Unavailable adapter " + settings.adapter]);
  const adapter = select(adapters,settings.adapter,"Network adapter");
  grid.append(field("Network adapter",adapter));
  const inputs = {};
  for (const [key,label,min,max] of [
    ["interval","Discovery interval (seconds)",10,3600],["rate","ICMP requests per second",1,20],
    ["budget","Maximum subnet addresses per scan",1,256],["retention","History retention (days)",1,3650],
    ["signal_reference","Calibrated RSSI at one meter (dBm)",-100,-10],["signal_exponent","Signal path-loss exponent",1,6]
  ]) {
    const input = node("input");
    input.type = "number"; input.value = settings[key]; input.min = min; input.max = max;
    inputs[key] = input; grid.append(field(label,input));
  }
  for (const [key,label] of [
    ["authorized","I own or administer the selected network and authorize discovery"],
    ["icmp","Enable rate-limited IPv4 ICMP and Windows name resolution"],
    ["mdns","Enable service discovery via local multicast DNS"],
    ["internet_location","Allow public IP estimates via ipwho.is"],
    ["tiles","Allow OpenStreetMap online map tiles"],
    ["consented_sharing","Allow manual import of consented device location records"],
  ]) {
    const [item,input] = check(label,settings[key]); inputs[key] = input;
    item.classList.add("wide"); grid.append(item);
  }
  const notifications = node("div","form-grid");
  const notificationInputs = {};
  const names = {new:"New devices",unknown:"Untrusted devices",trusted_offline:"Trusted devices offline",
    security:"Security alerts",gateway:"Gateway identity changes",duplicate:"Duplicate IP evidence",error:"Monitoring errors"};
  for (const [key,label] of Object.entries(names)) {
    const [item,input] = check(label,settings.notifications[key]);
    notificationInputs[key] = input; notifications.append(item);
  }
  const h = node("h3","","Desktop notifications");
  h.style.margin = "16px 0 9px";
  form.append(grid,h,notifications);
  const save = node("div","form-actions");
  save.append(button("Save settings",async ()=>{
    const values = {adapter:adapter.value,notifications:{}};
    for (const [key,input] of Object.entries(inputs)) {
      if (input.type === "number" && (input.value === "" || !input.checkValidity())) {
        input.reportValidity(); toast("Enter a valid number for each discovery setting.",true); return;
      }
      values[key] = input.type === "checkbox" ? input.checked : Number(input.value);
    }
    for (const [key,input] of Object.entries(notificationInputs)) values.notifications[key] = input.checked;
    await perform("save_settings",[values],"Settings saved");
  },"primary"));
  form.append(save);
  const location = node("div","panel-body");
  location.append(node("p","help","Windows host location stays in memory until cleared or the app closes. Location permission is controlled by Windows. Optional device records expire after 30 minutes and can be removed immediately from device details."));
  const locControls = node("div","inline");
  locControls.append(button("Request host location",()=>perform("host_location",["request"],"Host location updated")),
    button("Clear host location",()=>perform("host_location",["clear"],"Host location cleared")),
    button("Windows permissions",()=>perform("host_location_permission")));
  location.append(locControls);
  const storage = node("div","panel-body");
  storage.append(node("p","help","Backups include persisted device addresses, names, notes, settings and history. To remove data, type DELETE and choose a deletion scope."));
  const confirmation = textField("",6);
  confirmation.placeholder = "Type DELETE";
  confirmation.setAttribute("aria-label","Deletion confirmation");
  const controls = node("div","inline");
  controls.append(button("Back up SQLite",()=>perform("download",["sqlite",false],"Database backup saved")),confirmation,
    button("Delete history",()=>perform("clear_data",[false,confirmation.value],"History deleted"),"danger"),
    button("Delete inventory and history",()=>perform("clear_data",[true,confirmation.value],"Inventory and history deleted"),"danger"));
  storage.append(controls);
  wrap.append(panel("Discovery & privacy",form),panel("Windows Location Services",location),panel("Local data",storage));
  return wrap;
}
