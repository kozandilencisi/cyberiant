/* CYBERIANT lightweight web UI. No frameworks, no WebGL. Talks to the same HudServer the 3D
   page uses: Server-Sent Events on /events, JSON POSTs with the per-zone token header.
   All model/user/feed text is rendered with textContent only (never innerHTML), so nothing
   the model or an external source produces can inject markup. */
(function () {
  "use strict";
  var meta = function (n) { var m = document.querySelector('meta[name="' + n + '"]'); return m ? m.content : ""; };
  var TOKEN = meta("cyberiant-token");
  var ZONE = meta("cyberiant-zone") || "local";
  var SQ = ZONE === "local" && TOKEN ? "?t=" + encodeURIComponent(TOKEN) : "";

  var wrap = document.getElementById("wrap");
  var feed = document.getElementById("feed");
  var input = document.getElementById("input");
  var body = document.body;
  var modelSel = document.getElementById("model");
  var agentSel = document.getElementById("agent");
  var curStream = null;        // the assistant bubble currently being streamed into

  // ---- helpers -----------------------------------------------------------
  function atBottom() { return feed.scrollHeight - feed.scrollTop - feed.clientHeight < 80; }
  function scroll() { feed.scrollTop = feed.scrollHeight; }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function add(node) {
    var stick = atBottom();
    wrap.appendChild(node);
    if (stick) scroll();
    return node;
  }
  function setState(s) { body.dataset.state = s || "idle"; label(s); }
  var LABELS = { idle: "ready", thinking: "thinking", listening: "listening",
    executing: "working", speaking: "speaking", approval: "needs you" };
  function label(s) {
    if (body.classList.contains("offline")) return;
    document.getElementById("statelabel").textContent = LABELS[s] || "ready";
  }

  // ---- message rendering -------------------------------------------------
  function userMsg(text) {
    curStream = null;
    var m = el("div", "msg user"); m.appendChild(el("div", "bubble", text)); add(m);
  }
  function streamToken(text) {
    if (!curStream) {
      var m = el("div", "msg cyberiant");
      curStream = el("div", "bubble cursor", "");
      m.appendChild(curStream); add(m);
    }
    curStream.textContent += text;
    if (atBottom()) scroll();
  }
  function finalMsg(text, seconds) {
    var stick = atBottom();
    if (!curStream) {                       // no streamed tokens: show the whole answer
      if (!text) return;
      var m = el("div", "msg cyberiant");
      curStream = el("div", "bubble", ""); m.appendChild(curStream); add(m);
    }
    if (text && !curStream.textContent) curStream.textContent = text;
    curStream.classList.remove("cursor");
    if (seconds != null) {
      var metaEl = el("div", "meta", (document.title || "Assistant") + " · " + Number(seconds).toFixed(1) + "s");
      curStream.parentNode.appendChild(metaEl);
    }
    curStream = null;
    if (stick) scroll();
  }
  function activity(icon, text, isErr) {
    var a = el("div", "act" + (isErr ? " err" : ""));
    a.appendChild(el("span", "ico", icon));
    a.appendChild(el("span", null, text));
    add(a);
  }

  // ---- approvals ---------------------------------------------------------
  var ap = document.getElementById("approval");
  var apYes = document.getElementById("ap-yes");
  var curApproval = null;
  if (ZONE === "public") apYes.style.display = "none";   // public can decline, not approve
  function showApproval(d) {
    curApproval = d.id;
    document.getElementById("ap-risk").textContent = (d.risk || "approval") + " · approval";
    document.getElementById("ap-what").textContent = d.summary || d.tool || "Approve this action?";
    ap.classList.add("show"); setState("approval"); scroll();
  }
  function hideApproval() { ap.classList.remove("show"); curApproval = null; }
  function answer(ok) {
    if (curApproval == null) return;
    post("/api/approve", { id: curApproval, approved: ok });
    hideApproval();
  }
  apYes.onclick = function () { answer(true); };
  document.getElementById("ap-no").onclick = function () { answer(false); };

  // ---- network -----------------------------------------------------------
  function post(path, bodyObj) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Cyberiant-Token": TOKEN },
      body: JSON.stringify(bodyObj || {})
    }).catch(function () { return null; });
  }
  function send() {
    var text = input.value.trim();
    if (!text) return;
    var agent = agentSel && agentSel.value;
    var outgoing = (agent && agent !== "auto") ? ("Ask the " + agent + " agent to: " + text) : text;
    input.value = ""; sizeInput();
    post("/api/send", { text: outgoing }).then(function (r) {
      if (r && r.status === 429) activity("⏳", "Busy — try again in a moment.");
      else if (r && !r.ok) activity("⚠", "Could not send (" + r.status + ").", true);
    });
  }
  document.getElementById("send").onclick = send;
  document.getElementById("stop").onclick = function () { post("/api/stop", {}); };
  // browser-only: no microphone / push-to-talk (the mic stays hidden)

  // ---- composer ----------------------------------------------------------
  function sizeInput() { input.style.height = "auto"; input.style.height = Math.min(input.scrollHeight, 140) + "px"; }
  input.addEventListener("input", sizeInput);
  input.addEventListener("keydown", function (e) {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); }
  });

  // ---- event handling ----------------------------------------------------
  function handle(d) {
    switch (d.kind) {
      case "user": if (d.text) userMsg(d.text); break;
      case "token": if (d.text) streamToken(d.text); break;
      case "assistant": finalMsg(d.text, d.seconds); break;
      case "state": setState(d.state); break;
      case "tool_start": activity("⚙", d.summary || d.tool || "working…"); break;
      case "tool_end": if (!d.ok) activity("✗", (d.tool || "tool") + ": " + (d.preview || "failed"), true); break;
      case "tool_denied": activity("⛔", (d.tool || "tool") + " not run: " + (d.reason || ""), true); break;
      case "plan":
        activity("◆", "Plan: " + (d.steps || []).map(function (s, i) { return (i + 1) + ". " + s; }).join("  ")); break;
      case "notice": if (d.text) activity("›", d.text); break;
      case "memory": if (d.text) activity("🧠", "remembered: " + d.text); break;
      case "reminder": if (d.text) activity("⏰", "Reminder: " + d.text); break;
      case "approval_request": showApproval(d); break;
      case "approval_resolved": hideApproval(); break;
    }
  }

  // ---- startup: status, history, live stream -----------------------------
  function getJSON(path) {
    return fetch(path + SQ, { headers: { "X-Cyberiant-Token": TOKEN } })
      .then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; });
  }
  // model + agent selectors
  function option(value, text) { var o = el("option"); o.value = value; o.textContent = text; return o; }
  var modelMeta = {};
  function loadModels() {
    getJSON("/api/models").then(function (m) {
      if (!m || !m.models) return;
      modelSel.textContent = ""; modelMeta = {};
      m.models.forEach(function (mod) {
        modelMeta[mod.id] = mod;
        var txt = mod.label + " · " + mod.approx_size + (mod.available ? "" : " · not installed");
        var o = option(mod.id, txt);
        o.title = (mod.context || "") + (mod.note ? " — " + mod.note : "");
        modelSel.appendChild(o);
      });
      if (m.current) modelSel.value = m.current;
    });
  }
  modelSel.onchange = function () {
    var id = modelSel.value, mod = modelMeta[id] || {};
    post("/api/model", { model: id }).then(function (r) {
      return r && r.json ? r.json().catch(function () { return null; }) : null;
    }).then(function (j) {
      if (j && j.ok) {
        activity("◎", "Model switched to " + (mod.label || id) + ".");
        if (mod.available === false)
          activity("⚠", "That model isn't installed yet — run:  ollama pull " + id, true);
      } else {
        activity("⚠", "Could not switch — only the three approved models are allowed.", true);
      }
    });
  };
  function loadAgents() {
    getJSON("/api/agents").then(function (a) {
      if (!a || !a.length) { agentSel.style.display = "none"; return; }
      agentSel.textContent = "";
      agentSel.appendChild(option("auto", "Agent: Auto"));
      a.forEach(function (ag) { agentSel.appendChild(option(ag.key, ag.name)); });
      agentSel.value = "auto";
    });
  }
  // live system-status readout (built with DOM nodes only — never innerHTML)
  var sysEl = document.getElementById("sys");
  function sysItem(lbl, val, cls) {
    var sp = el("span");
    sp.appendChild(document.createTextNode(lbl + " "));
    sp.appendChild(el("b", cls || null, String(val)));
    return sp;
  }
  function refreshStatus() {
    getJSON("/api/status").then(function (s) {
      if (!s) return;
      if (s.model) {
        for (var i = 0; i < modelSel.options.length; i++)
          if (modelSel.options[i].value === s.model) modelSel.value = s.model;
      }
      document.title = (s.name || "Cyber Assistant");
      sysEl.textContent = "";
      sysEl.appendChild(sysItem("Ollama", s.ollama ? "on" : "off", s.ollama ? "on" : "off"));
      sysEl.appendChild(sysItem("HERMES", s.agents != null ? s.agents : 0));
      sysEl.appendChild(sysItem("Learn", s.learning ? "on" : "off", s.learning ? "on" : "off"));
      if (s.cpu != null) sysEl.appendChild(sysItem("CPU", s.cpu + "%"));
      if (s.ram != null) sysEl.appendChild(sysItem("RAM", s.ram + "%"));
    });
  }
  loadModels(); loadAgents(); refreshStatus();
  setInterval(refreshStatus, 8000);
  getJSON("/api/history").then(function (h) {
    if (h && h.length) { h.forEach(handle); }
    connect();
  }, connect);

  var es = null, retry = null;
  function online(on) {
    body.classList.toggle("offline", !on);
    if (on) label(body.dataset.state);
    else document.getElementById("statelabel").textContent = "offline";
  }
  function connect() {
    if (es) { try { es.close(); } catch (e) {} }
    es = new EventSource("/events" + SQ);
    es.onopen = function () { online(true); };
    es.onmessage = function (ev) {
      online(true);
      var d; try { d = JSON.parse(ev.data); } catch (e) { return; }
      if (d && d.kind) handle(d);
    };
    es.onerror = function () {
      online(false);
      // EventSource retries on its own, but if the server went away we nudge a reconnect.
      if (es && es.readyState === 2) {        // CLOSED
        clearTimeout(retry); retry = setTimeout(connect, 2500);
      }
    };
  }
})();
