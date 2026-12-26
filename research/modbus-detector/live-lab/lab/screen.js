"use strict";
const $ = id => document.getElementById(id);
const clock = t => new Date(t * 1000).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit"});
let names = {}, titles = {}, shown = "";

function cell(row, text, name) {
  const td = row.insertCell();
  td.textContent = text;
  if (name) td.className = name;
  return td;
}

async function ask(request) {
  await fetch("/request", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(request)});
  refresh();
}

function firstUrgent(run, next, alerts) {
  const end = Math.min(run.end ? run.end + 30 : Infinity, next ? next.start : Infinity);
  const a = alerts.filter(a => a.level === "urgent" && a.last + 10 >= run.start && a.raised >= run.start && a.raised <= end);
  if (a.length) return ["after " + Math.max(1, Math.round(a[0].raised - run.start)) + " s: " + a[0].meaning, run.attack ? "ok" : "urgent"];
  if (!run.end || Date.now() / 1000 < run.end + 25) return ["waiting", "soft"];
  return run.attack ? ["none, the attack was missed", "urgent"] : ["none, as it should be", "ok"];
}

function draw(s) {
  names = s.names;
  titles = Object.fromEntries(s.devices.map(d => [d.name, d.title]));
  const old = Date.now() / 1000 - s.time > 15;
  const learning = Math.round(s.progress * 100);
  $("state").textContent = old ? "The lab has stopped sending data" : s.learning ? "Learning the normal traffic: " + learning + " %" : s.running ? "Watching. A scenario is running" : "Watching";
  $("state").className = old ? "urgent" : s.learning ? "review" : "ok";
  const tank = s.plant.plc1, dose = s.plant.plc2;
  if (tank) {
    $("water").style.height = tank[0] / 10 + "%";
    $("level").textContent = (tank[0] / 10).toFixed(1) + " %";
    $("pump").textContent = tank[11] ? (tank[1] ? "running" : "resting") : "forbidden";
    $("pump").className = tank[11] ? "" : "urgent";
  }
  if (dose) {
    $("chlorine").textContent = (dose[0] / 100).toFixed(2) + " mg/l";
    $("dosing").textContent = dose[11] ? dose[1] + " %" : "switched off";
    $("dosing").className = dose[11] ? "" : "urgent";
  }
  const busy = old || s.learning || !!s.running, box = $("scenarios");
  if (!box.children.length) for (const x of s.scenarios) {
    const b = document.createElement("button"), small = document.createElement("small");
    b.append(x.title, small);
    small.textContent = x.text;
    b.addEventListener("click", () => ask({do: "run", name: x.name}));
    box.append(b);
  }
  for (const b of box.children) b.disabled = busy;
  $("relearn").disabled = busy;
  const now = JSON.stringify([s.alerts, s.runs, Math.floor(s.time / 5)]);
  if (now === shown) return;
  shown = now;
  $("alerts").replaceChildren();
  for (const a of [...s.alerts].reverse()) {
    const row = $("alerts").insertRow(), device = names[a.address];
    cell(row, clock(a.first) + (a.last > a.first ? " to " + clock(a.last + 10) : ""), "time");
    cell(row, a.level === "urgent" ? "Urgent" : a.approved ? "Approved" : "Check", a.approved ? "soft" : a.level);
    cell(row, a.meaning);
    cell(row, a.address === "0.0.0.0" ? "many" : (device ? titles[device] + ", " : "") + a.address);
    const last = cell(row, "");
    if (a.level === "review" && !a.approved) {
      const b = document.createElement("button");
      b.textContent = "Approve";
      b.disabled = busy;
      b.addEventListener("click", () => ask({do: "approve", id: a.id}));
      last.append(b);
    }
  }
  $("none").hidden = s.alerts.length > 0;
  $("runs").replaceChildren();
  s.runs.forEach((r, i) => {
    const row = $("runs").insertRow(0), [text, name] = firstUrgent(r, s.runs[i + 1], s.alerts);
    cell(row, clock(r.start), "time");
    cell(row, r.title + (r.attack ? " (attack)" : " (harmless)"));
    cell(row, text, name);
  });
  $("noruns").hidden = s.runs.length > 0;
}

async function refresh() {
  try {
    const r = await fetch("/status");
    if (r.ok) return draw(await r.json());
  } catch (e) { /* shown below */ }
  $("state").textContent = "The lab is not running yet";
  $("state").className = "review";
}

$("relearn").addEventListener("click", () => ask({do: "relearn"}));
refresh();
setInterval(refresh, 1500);
