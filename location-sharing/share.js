"use strict";
const record = document.getElementById("record");
const status = document.getElementById("status");
const copy = document.getElementById("copy");
let request = 0;
document.getElementById("stop").onclick = () => {
  request++;
  record.value = "";
  copy.disabled = true;
  status.textContent = "Location cleared from this page.";
};
document.getElementById("capture").onclick = () => {
  if (!navigator.geolocation || !isSecureContext) {
    status.textContent = "This browser requires a secure context to access location.";
    return;
  }
  const current = ++request;
  record.value = "";
  copy.disabled = true;
  status.textContent = "Waiting for browser location permission…";
  navigator.geolocation.getCurrentPosition((position) => {
    if (current !== request) return;
    const {latitude,longitude,accuracy} = position.coords;
    record.value = JSON.stringify({version:1,latitude,longitude,accuracy,measured_at:new Date(position.timestamp).toISOString()});
    status.textContent = "One position received. Copy it only if you consent to sharing it.";
    copy.disabled = false;
  }, (error) => {
    if (current === request) status.textContent = error.message || "Location unavailable.";
  }, {enableHighAccuracy:true,timeout:18000,maximumAge:0});
};
copy.onclick = async () => {
  try { await navigator.clipboard.writeText(record.value); status.textContent = "Location record copied."; }
  catch { record.select(); status.textContent = "Select and copy the record using your browser."; }
};
