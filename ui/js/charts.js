"use strict";
function chart(kind) {
  const area = node("div","panel-body chart-area");
  const holder = node("div");
  holder.style.height = "100%";
  const canvas = node("canvas");
  canvas.setAttribute("aria-label",kind === "traffic" ? "Host adapter byte deltas" : "Online and offline device counts");
  canvas.setAttribute("role","img");
  const message = empty("Waiting for authorized scan results.");
  holder.append(canvas);
  area.append(holder,message);
  let instance, last;
  function update() {
    const rows = [...app.data.scans].reverse();
    const signature = JSON.stringify(rows);
    if (signature === last) return;
    last = signature;
    const colors = ["#59f6ba","#64dffc"];
    const pairs = kind === "traffic" ? [["Received","bytes_recv"],["Sent","bytes_sent"]] :
      [["Online","online"],["Offline","offline"]];
    const labels = rows.map((row)=>new Date(row.ts).toLocaleTimeString());
    const datasets = pairs.map(([label,key],i)=>({
      label,borderColor:colors[i],backgroundColor:colors[i],tension:.22,pointRadius:2,pointHoverRadius:5,
      data:rows.map((row,index)=>{
        if (kind !== "traffic") return row[key];
        const prior = rows[index-1]?.counters[key], current = row.counters[key];
        return prior == null || current == null || current < prior ? null : current-prior;
      })
    }));
    const available = datasets.some((set)=>set.data.some((value)=>value != null));
    holder.hidden = !available;
    message.hidden = available;
    if (!available || typeof Chart === "undefined") {
      if (instance) { instance.destroy(); instance = null; }
      if (available) { holder.hidden = true; message.hidden = false; message.textContent = "Chart library unavailable."; }
      return;
    }
    if (instance) { instance.data = {labels,datasets}; instance.update("none"); return; }
    instance = new Chart(canvas,{type:"line",data:{labels,datasets},options:{
      maintainAspectRatio:false,animation:false,interaction:{mode:"index",intersect:false},
      plugins:{legend:{labels:{color:"#a8c1c8",usePointStyle:true}}},
      scales:{x:{ticks:{color:"#88a7b1",maxTicksLimit:6},grid:{color:"#22333c"}},
        y:{beginAtZero:true,ticks:{color:"#88a7b1",precision:0},grid:{color:"#22333c"}}}
    }});
  }
  app.refreshers.push(update);
  app.cleanups.push(()=>instance?.destroy());
  requestAnimationFrame(update);
  return area;
}
