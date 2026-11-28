"use strict";
function geographicMap(preview = false) {
  const wrap = node("div");
  const view = node("div","map-box " + (preview ? "preview-map" : ""));
  const note = node("div","map-note");
  const tableHost = node("div");
  const toolbar = node("div","toolbar");
  const query = search("Search geographic devices");
  const filter = select([["all","All statuses"],["online","Online"],["offline","Offline"],["unverified","Unverified"]], "all", "Map device status");
  if (!preview) wrap.append(toolbar);
  wrap.append(panel("Geographic view",view),note);
  if (!preview) wrap.append(panel("Devices without coordinates",tableHost));
  let failedTiles = false, tiles, map, groups, accuracy, previousKey, initialFit = false;
  function update(force = false) {
    if (!map) return;
    const locations = new Map();
    const unlocated = [];
    for (const row of app.data.devices) {
      if (!deviceMatches(row,query.value) || filter.value !== "all" && row.status !== filter.value) continue;
      const location = row.location;
      if (!location) { unlocated.push(row); continue; }
      const key = location.kind === "Shared estimate" ? "shared" : row.id;
      if (!locations.has(key)) locations.set(key,{location,rows:[]});
      locations.get(key).rows.push(row);
    }
    const key = JSON.stringify([app.data.settings.tiles,[...locations.values()].map((entry) => [
      entry.location, entry.rows.map((row) => [row.id,deviceName(row),row.status,row.icon,row.category,row.manufacturer])
    ]),unlocated.map((row) => [row.id,deviceName(row),row.status])]);
    if (!force && key === previousKey) return;
    previousKey = key;
    if (app.data.settings.tiles && !tiles) {
      tiles = L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png",
        {maxZoom:19,attribution:"© OpenStreetMap contributors",pane:"tilePane"}).addTo(map);
      tiles.on("tileerror", () => { failedTiles = true; status(); });
    } else if (!app.data.settings.tiles && tiles) {
      tiles.remove();
      tiles = null;
      failedTiles = false;
    }
    groups.clearLayers();
    accuracy.clearLayers();
    const points = [];
    for (const {location,rows} of locations.values()) {
      const point = [location.lat,location.lon];
      points.push(point);
      const shared = location.kind === "Shared estimate";
      const vendor = !shared && rows[0].manufacturer;
      const vendorBadge = vendor ? vendor.trim().split(/\s+/).slice(0,2).map((word)=>word[0]).join("").toUpperCase() : "";
      const icon = L.divIcon({className:"map-pin " + (shared ? "shared" : "") +
        (rows.every((row)=>row.status === "offline") ? " offline" : ""),
        html: node("span","",shared ? String(rows.length) : vendorBadge || deviceIcon(rows[0])),iconSize:[30,30],iconAnchor:[15,15]});
      const marker = L.marker(point,{icon,title:shared ? "Shared public IP estimate" : deviceName(rows[0]) + (vendor ? " · " + vendor : "")});
      const popup = node("div");
      popup.append(node("h3","",shared ? "Shared public IP estimate" : deviceName(rows[0])),locationFacts(location));
      const members = node("div","scroll-list");
      for (const row of rows) {
        const item = node("div","event");
        item.append(button(deviceName(row),()=>showDevice(row.id)),node("small","",
          row.category + " · " + row.status + (row.manufacturer ? " · " + row.manufacturer : "")));
        members.append(item);
      }
      popup.append(members);
      marker.bindPopup(popup,{maxWidth:280,maxHeight:300});
      if (!shared) marker.on("click",()=>showDevice(rows[0].id));
      groups.addLayer(marker);
      if (location.accuracy !== null) L.circle(point,{radius:location.accuracy,color:"#59f6ba",fillOpacity:.13,weight:1}).addTo(accuracy);
    }
    if (!preview) tableHost.replaceChildren(table(["Device","IPv4","Status"],unlocated.map((row)=>[
      button(deviceName(row),()=>showDevice(row.id)),row.ip,statePill(row.status)
    ]),"No devices without coordinates in this view."));
    if (!initialFit && points.length) {
      initialFit = true;
      map.fitBounds(L.latLngBounds(points),{maxZoom:6,padding:[35,35]});
    }
    status();
  }
  function status() {
    const messages = [];
    if (!app.data.settings.tiles) messages.push("Offline base map · Natural Earth");
    if (failedTiles) messages.push("Online tiles unavailable. Offline land outlines remain available.");
    if (app.data.location_error) messages.push("Public IP lookup unavailable.");
    if (!app.data.shared && !app.data.host_location) messages.push("No geographic positions collected.");
    if (app.data.shared) messages.push("Shared public IP estimates describe the computer’s internet egress.");
    note.textContent = messages.join(" · ") || "Coordinates and accuracy are shown on each marker.";
  }
  toolbar.append(query,filter,button("Fit locations",()=>{
    initialFit=false; update(true);
    if (!initialFit) map?.setView([20,0],2);
  }),button("Locate this PC",()=>perform("host_location",["request"],"Host location updated")));
  query.oninput = filter.onchange = () => update();
  requestAnimationFrame(() => {
    if (!view.isConnected) return;
    if (typeof L === "undefined") { view.append(empty("The bundled map library could not load.")); return; }
    map = L.map(view,{minZoom:1,maxZoom:19,scrollWheelZoom:!preview,zoomAnimation:false,fadeAnimation:false}).setView([20,0],2);
    map.attributionControl.setPrefix(false);
    map.createPane("landPane");
    map.getPane("landPane").style.zIndex = "150";
    L.geoJSON(NATURAL_EARTH_LAND,{pane:"landPane",interactive:false,
      style:{color:"#315461",fillColor:"#183843",weight:1,fillOpacity:1}}).addTo(map);
    map.attributionControl.addAttribution("Natural Earth");
    accuracy = L.layerGroup().addTo(map);
    groups = L.markerClusterGroup({maxClusterRadius:48,showCoverageOnHover:false,animate:false,
      iconCreateFunction: (cluster) => L.divIcon({className:"map-pin",html:String(cluster.getChildCount()),iconSize:[32,32]})}).addTo(map);
    update(true);
    app.cleanups.push(() => map.remove());
  });
  app.refreshers.push(update);
  return wrap;
}
