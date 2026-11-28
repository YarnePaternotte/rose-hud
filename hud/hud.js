// Rose HUD, H1 milestone 1: show the laptop's live events as they arrive (served by the NAS).
"use strict";

const $ = (id) => document.getElementById(id);
const LOG_MAX = 120;
let socket = null;
let retry = 500;
let currentState = "idle";
let turnReply = "";

function time() {
  return new Date().toLocaleTimeString("en-GB", { hour12: false });
}

function log(kind, text) {
  const item = document.createElement("li");
  if (kind === "tool") item.className = "tool";
  const name = document.createElement("b");
  name.textContent = kind.toUpperCase();
  item.append(`${time()} `, name, text ? ` ${text}` : "");
  const list = $("log");
  list.prepend(item);
  while (list.children.length > LOG_MAX) list.lastChild.remove();
}

function setLink(on, text) {
  $("link-dot").classList.toggle("on", on);
  $("link").textContent = text;
}

function setState(state, mode) {
  currentState = state;
  const word = $("state-word");
  const label = state === "recording" ? "LISTENING" : state === "processing" ? "THINKING" : "IDLE";
  word.textContent = label;
  word.className = `state-word ${state}`;
  $("state").textContent = `${state}${mode ? " · " + mode : ""}`;
  if (state === "recording") {
    turnReply = "";
    $("reply").textContent = "";
  }
  if (state !== "recording") setLevel(-90);
}

function setLevel(db) {
  // -60 dBFS (quiet room) to 0 dBFS (loud): a real level, no smoothing beyond the CSS transition
  const fraction = Math.max(0, Math.min(1, (db + 60) / 60));
  $("meter").style.width = `${(fraction * 100).toFixed(1)}%`;
  $("db").textContent = db > -90 ? `${db.toFixed(1)} dBFS` : "-- dBFS";
}

function setContext(info) {
  if (!info || !info.used) return;
  const size = info.size ? ` / ${info.size}` : "";
  $("context").textContent = `CONTEXT ${info.used}${size} TOKENS · ${info.turns} TURNS`;
}

function setTiming(last) {
  if (!last) return;
  $("timing").textContent = `LAST ASK ${Math.round(last.to_answer_ms)} MS TO FIRST WORD`;
}

let laptopLinked = false;

function showLink() {
  if (socket && socket.readyState === WebSocket.OPEN) {
    setLink(laptopLinked, laptopLinked ? "LINKED" : "NAS OK · LAPTOP OFFLINE");
  }
}

function laptop(e) {
  // the laptop's snapshot: on page load (hello) and whenever its daemon (re)connects
  if (e.version) $("version").textContent = `LINUXFLOW ${e.version} · ${String(e.name || "").toUpperCase()}`;
  setState(e.state || "idle", e.mode);
  setContext(e.context);
  setTiming(e.last_assist);
}

const handlers = {
  hello(e) {
    laptopLinked = Boolean(e.linked);
    $("log").replaceChildren();
    for (const old of e.recent || []) {
      const handle = handlers[old.event];
      if (handle && old.event !== "hello") handle(old);
    }
    laptop(e);  // after the replay: the state as it is now
    log("hud", `service ${e.service}`);
    showLink();
  },
  laptop(e) {
    laptop(e);
    log("laptop", `linuxflow ${e.version}`);
  },
  link(e) {
    laptopLinked = Boolean(e.linked);
    log("link", laptopLinked ? "laptop linked" : "laptop gone");
    showLink();
  },
  state(e) {
    setState(e.state, e.mode);
    log("state", `${e.state}${e.mode ? " (" + e.mode + ")" : ""}`);
  },
  level(e) {
    if (currentState === "recording") setLevel(e.db);
  },
  transcript(e) {
    $("heard").textContent = e.text || "";
    if (e.final) log("heard", `${(e.text || "").length} chars`);
  },
  reply(e) {
    turnReply = turnReply ? `${turnReply} ${e.text}` : e.text;
    $("reply").textContent = turnReply;
    $("state-word").textContent = "SPEAKING";
    log("reply", `${(e.text || "").length} chars`);
  },
  tool(e) { log("tool", e.name); },
  progress(e) { log("progress", e.step || ""); },
  context(e) { setContext(e); },
  answer(e) { log("answer", `${e.chars} chars`); },
  done(e) { log("done", `${e.chars} chars`); },
  message(e) { log("message", e.text || ""); },
  language(e) { log("language", e.language); },
};

function connect() {
  const scheme = location.protocol === "https:" ? "wss" : "ws";
  socket = new WebSocket(`${scheme}://${location.host}/ws`);
  socket.onopen = () => {
    retry = 500;
  };
  socket.onmessage = (message) => {
    let event;
    try {
      event = JSON.parse(message.data);
    } catch (_err) {
      return;
    }
    const handle = handlers[event.event];
    if (handle) handle(event);
    else log(String(event.event || "?"), "");
  };
  socket.onclose = (closed) => {
    if (closed.code === 1006 && retry >= 4000) {
      // refused again and again: maybe the login ran out; the page itself will say so
      fetch("/hud.js", { method: "HEAD" }).then((r) => { if (r.status === 403) location.reload(); });
    }
    setLink(false, "NAS UNREACHABLE · RETRYING");
    setTimeout(connect, retry);
    retry = Math.min(retry * 2, 8000);
  };
}

setInterval(() => { $("clock").textContent = time(); }, 1000);
$("clock").textContent = time();
connect();
