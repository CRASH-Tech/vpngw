// Mesh map: nodes, links and users of the mesh, live (no inline scripts: strict CSP).
(function () {
  "use strict";
  const svg = document.getElementById("mesh-map");
  if (!svg) return;
  const panel = document.getElementById("mesh-panel");
  const usersBox = document.getElementById("mesh-users");
  const updated = document.getElementById("mesh-updated");
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const NS = "http://www.w3.org/2000/svg";
  const W = 1000, H = 620, R = 30;

  let map = null;          // last map from the stream
  let sessions = [];       // users of all nodes (when shown)
  let sessionErrors = {};
  let selected = null;     // {kind: "node"|"link"|"user", id}
  const placed = {};       // key → {x, y}: where nodes are drawn now
  let drag = null;

  // --- helpers ---
  function el(name, attrs, parent) {
    const e = document.createElementNS(NS, name);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function h(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    for (const k in attrs || {}) {
      if (k === "class") e.className = attrs[k];
      else e.setAttribute(k, attrs[k]);
    }
    for (const c of kids) {
      if (c == null || c === false) continue;
      e.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
    }
    return e;
  }
  function bytes(n) {
    const u = ["B", "KiB", "MiB", "GiB", "TiB"];
    let i = 0;
    n = Number(n) || 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : String(Math.round(n))) + " " + u[i];
  }
  function rate(bps) {
    const bits = (Number(bps) || 0) * 8;
    if (bits < 1000) return Math.round(bits) + " bit/s";
    const u = ["kbit/s", "Mbit/s", "Gbit/s"];
    let v = bits / 1000, i = 0;
    while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
    return v.toFixed(v < 10 ? 1 : 0) + " " + u[i];
  }
  function ms(v) { return v ? (v < 10 ? v.toFixed(1) : Math.round(v)) + " ms" : "—"; }
  function pct(v) { return v ? (v * 100).toFixed(v < 0.1 ? 1 : 0) + "%" : "0%"; }
  function ago(t) {
    if (!t || t.startsWith("0001")) return "—";
    const s = Math.max(0, (Date.now() - Date.parse(t)) / 1000);
    if (s < 60) return Math.round(s) + " s ago";
    if (s < 3600) return Math.round(s / 60) + " min ago";
    if (s < 86400) return Math.round(s / 3600) + " h ago";
    return Math.round(s / 86400) + " d ago";
  }
  function short(key) { return key ? key.slice(0, 8) + "…" : ""; }
  function nodeByKey(k) { return map && map.nodes.find((n) => n.key === k); }
  function nodeByName(name) {
    return map && map.nodes.find((n) => n.name.toLowerCase() === String(name).toLowerCase());
  }
  function pill(cls, text, title) { const p = h("span", { class: "pill " + cls }, text); if (title) p.title = title; return p; }

  const roles = {
    here: ["ok", "offered here"],
    active: ["ok", "in use"],
    balance: ["ok", "shares the clients"],
    backup: ["", "backup"],
    down: ["bad", "down"],
    rule: ["", "left out by a rule"],
    acl: ["warn", "not offered to this node"],
    host: ["", "not used: this node's own routes"],
  };

  // --- layout ---
  function layout() {
    const nodes = map.nodes;
    const free = nodes.filter((n) => !n.pos && !placed[n.key]);
    const cx = W / 2, cy = H / 2 - 10, rx = W / 2 - 170, ry = H / 2 - 110;
    const all = nodes.slice().sort((a, b) => (a.self ? -1 : b.self ? 1 : a.name.localeCompare(b.name)));
    all.forEach((n, i) => {
      if (n.pos) { placed[n.key] = { x: n.pos.x, y: n.pos.y }; return; }
      if (placed[n.key] || !free.includes(n)) return;
      const a = -Math.PI / 2 + (2 * Math.PI * i) / all.length;
      placed[n.key] = all.length === 1 ? { x: cx, y: cy } : { x: cx + rx * Math.cos(a), y: cy + ry * Math.sin(a) };
    });
  }

  function linkClass(l) {
    if (l.state === "down") return "bad dash";
    if (l.state === "disabled") return "off dash";
    if (l.state === "degraded" || l.loss > 0.01) return "warn";
    return "ok";
  }
  function linkWidth(l) { return 2 + Math.min(10, Math.log10(1 + (l.rate || 0) / 1000) * 3); }
  function nodeClass(n) {
    if (n.self) return "self";
    return n.reachable ? "ok" : "bad";
  }

  // --- drawing ---
  function render() {
    if (!map) return;
    layout();
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    const gl = el("g", { class: "links" }, svg);
    for (const l of map.links) {
      const a = placed[l.a], b = placed[l.b];
      if (!a || !b) continue;
      const id = l.a + "|" + l.b;
      const g = el("g", { class: "ml " + linkClass(l) + (selected && selected.kind === "link" && selected.id === id ? " sel" : ""), "data-link": id }, gl);
      el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: "hit" }, g);
      el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: "wire", "stroke-width": linkWidth(l) }, g);
      if (l.state !== "down" && l.state !== "disabled" && l.rtt) {
        const t = el("text", { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 - 8, class: "lbl" }, g);
        t.textContent = ms(l.rtt) + (l.loss > 0.001 ? " · " + pct(l.loss) : "");
      }
      el("title", {}, g).textContent = (nodeByKey(l.a) || {}).name + " — " + (nodeByKey(l.b) || {}).name + ": " + l.state +
        (l.rtt ? ", " + ms(l.rtt) : "") + ", " + rate(l.rate);
    }
    highlightPaths(svg);
    if (usersBox.checked) drawUsers(svg);
    const gn = el("g", { class: "nodes" }, svg);
    for (const n of map.nodes) {
      const p = placed[n.key];
      const g = el("g", { class: "mn " + nodeClass(n) + (selected && selected.kind === "node" && selected.id === n.key ? " sel" : ""),
        transform: "translate(" + p.x + "," + p.y + ")", "data-node": n.key }, gn);
      el("circle", { r: R, class: "disc" }, g);
      const c = el("text", { y: 6, class: "count" }, g);
      c.textContent = n.sessions || "";
      const name = el("text", { y: R + 21, class: "name" }, g);
      name.textContent = n.name;
      if (n.exit) {
        const b = el("g", { class: "badge", transform: "translate(" + (R - 4) + "," + (-R + 4) + ")" }, g);
        el("circle", { r: 10 }, b);
        el("path", { d: "M0 -5.5L4.5 0H1.5V5H-1.5V0H-4.5Z" }, b);
      }
      const sub = el("text", { y: R + 38, class: "sub" }, g);
      const nets = (n.exports || []).filter((e) => e.prefix !== "0.0.0.0/0").length;
      sub.textContent = n.self ? "this node" : !n.reachable ? "unreachable" : (nets ? nets + " network" + (nets > 1 ? "s" : "") : "");
      el("title", {}, g).textContent = n.name + (n.sessions ? " · " + n.sessions + " session(s)" : "") + (n.exit ? " · internet exit" : "");
    }
    if (map.time) updated.textContent = "updated " + new Date(map.time).toLocaleTimeString();
    renderPanel();
  }

  // Users around their node.
  function drawUsers(root) {
    const g = el("g", { class: "users" }, root);
    const byNode = {};
    for (const s of sessions) (byNode[s.node] = byNode[s.node] || []).push(s);
    for (const name in byNode) {
      const n = nodeByName(name);
      if (!n || !placed[n.key]) continue;
      const p = placed[n.key], list = byNode[name];
      // Fan the users out on the side away from the middle of the map, where links rarely go.
      const out = Math.atan2(p.y - H / 2, p.x - W / 2) || -Math.PI / 2;
      const per = 9;
      list.forEach((s, i) => {
        const row = Math.floor(i / per), k = i % per, inRow = Math.min(per, list.length - row * per);
        const ring = R + 28 + (Math.sin(out) > 0.3 ? 34 : 0) + 16 * row;
        const a = out + (k - (inRow - 1) / 2) * 0.32;
        const x = p.x + ring * Math.cos(a), y = p.y + ring * Math.sin(a);
        const id = s.node + "|" + s.addr;
        const u = el("circle", { cx: x, cy: y, r: 6, class: "mu" + (selected && selected.kind === "user" && selected.id === id ? " sel" : ""), "data-user": id }, g);
        el("title", {}, u).textContent = s.user + " · " + s.proto + " · " + s.addr;
      });
    }
  }

  // The selected user's or node's way through the mesh.
  function highlightPaths(root) {
    if (!selected || selected.kind !== "node") return;
    const n = nodeByKey(selected.id);
    if (!n || n.self || !n.path) return;
    const self = map.nodes.find((x) => x.self);
    let prev = placed[self.key];
    const g = el("g", { class: "paths" }, root);
    for (const hop of n.path) {
      const hn = nodeByName(hop);
      if (!hn || !placed[hn.key]) break;
      const p = placed[hn.key];
      el("line", { x1: prev.x, y1: prev.y, x2: p.x, y2: p.y, class: "path" }, g);
      prev = p;
    }
  }

  // --- panel ---
  function renderPanel() {
    if (!selected) return;
    let body = null;
    if (selected.kind === "node") body = nodePanel(nodeByKey(selected.id));
    else if (selected.kind === "link") body = linkPanel(map.links.find((l) => l.a + "|" + l.b === selected.id));
    else if (selected.kind === "user") body = userPanel(sessions.find((s) => s.node + "|" + s.addr === selected.id));
    if (!body) { selected = null; panel.replaceChildren(h("p", { class: "faint" }, "Select a node, a link or a user.")); return; }
    if (panel.firstChild && panel.firstChild.dataset && panel.firstChild.dataset.keep === selected.kind + selected.id) {
      // Keep the history chart; refresh the facts only.
      const facts = panel.querySelector("[data-facts]");
      const fresh = body.querySelector("[data-facts]");
      if (facts && fresh) facts.replaceWith(fresh);
      return;
    }
    body.dataset.keep = selected.kind + selected.id;
    panel.replaceChildren(body);
    if (selected.kind === "link") loadHistory(map.links.find((l) => l.a + "|" + l.b === selected.id));
  }

  function dl(rows) {
    const d = h("dl", { class: "kv" });
    for (const [k, v] of rows) {
      if (v == null || v === "") continue;
      d.appendChild(h("dt", {}, k));
      d.appendChild(h("dd", {}, v));
    }
    return d;
  }

  function nodePanel(n) {
    if (!n) return null;
    const self = map.nodes.find((x) => x.self);
    const wrap = h("div", {});
    wrap.appendChild(h("h2", {}, n.name, " ", n.self ? pill("", "this node") : n.reachable ? pill("ok", "reachable") : pill("bad", "unreachable")));
    const facts = h("div", { "data-facts": "" });
    facts.appendChild(dl([
      ["Path", n.self ? null : !n.reachable ? "none: its traffic is dropped" : n.hops === 1 ? "direct link" : self.name + " → " + n.path.join(" → ")],
      ["Overlay address", n.addr],
      ["Interface", n.iface],
      ["Version", n.version],
      ["VPN sessions", String(n.sessions || 0)],
      ["Traffic with it", n.self ? null : "↓ " + bytes(n.rx) + " · ↑ " + bytes(n.tx)],
      ["Record", n.self ? null : ago(n.updated)],
      ["Key", h("span", { class: "mono key-wrap" }, n.key)],
    ]));
    const ex = n.exports || [];
    facts.appendChild(h("h3", { class: "mt-16" }, "Offers"));
    if (!ex.length) facts.appendChild(h("p", { class: "faint" }, "nothing"));
    for (const e of ex) {
      const r = roles[e.role] || ["", e.role];
      facts.appendChild(h("div", { class: "row mt-4" }, h("span", { class: "mono" }, e.prefix === "0.0.0.0/0" ? "internet" : e.prefix), " ",
        pill(r[0], r[1], e.rule ? "rule: " + e.rule : "")));
    }
    if (!n.allows_us) facts.appendChild(h("p", { class: "faint small mt-8" }, "Its TUNNEL_EXPORT_ACL does not name this node."));
    const links = map.links.filter((l) => l.a === n.key || l.b === n.key);
    facts.appendChild(h("h3", { class: "mt-16" }, "Links"));
    if (!links.length) facts.appendChild(h("p", { class: "faint" }, "none known"));
    for (const l of links) {
      const other = nodeByKey(l.a === n.key ? l.b : l.a) || { name: "?" };
      const a = h("a", { href: "#", class: "nowrap", "data-select-link": l.a + "|" + l.b }, other.name);
      facts.appendChild(h("div", { class: "row mt-4" }, a, " ", pill(linkClass(l).split(" ")[0], l.state),
        h("span", { class: "faint small" }, " " + ms(l.rtt) + " · " + rate(l.rate))));
    }
    const users = sessions.filter((s) => s.node === n.name);
    if (usersBox.checked) {
      facts.appendChild(h("h3", { class: "mt-16" }, "Users"));
      if (sessionErrors[n.name]) facts.appendChild(h("p", { class: "faint" }, "not available: " + sessionErrors[n.name]));
      else if (!users.length) facts.appendChild(h("p", { class: "faint" }, "nobody connected"));
      for (const s of users) {
        facts.appendChild(h("div", { class: "row mt-4" }, h("a", { href: "#", "data-select-user": s.node + "|" + s.addr }, s.user),
          h("span", { class: "faint small" }, " " + s.proto + " · " + s.addr)));
      }
    }
    wrap.appendChild(facts);
    return wrap;
  }

  function linkPanel(l) {
    if (!l) return null;
    const a = nodeByKey(l.a) || { name: "?" }, b = nodeByKey(l.b) || { name: "?" };
    const wrap = h("div", {});
    wrap.appendChild(h("h2", {}, a.name + " — " + b.name));
    const facts = h("div", { "data-facts": "" });
    facts.appendChild(dl([
      ["State", pill(linkClass(l).split(" ")[0], l.state)],
      ["Round trip", ms(l.rtt)],
      ["Loss", pct(l.loss)],
      ["MTU", l.mtu ? String(l.mtu) : null],
      ["Traffic now", rate(l.rate)],
      ["Values", l.own ? "live (a link of this node)" : "from the nodes' records (every 30 s)"],
    ]));
    wrap.appendChild(facts);
    wrap.appendChild(h("h3", { class: "mt-16" }, "Last hour"));
    wrap.appendChild(h("div", { id: "mesh-history" }, h("p", { class: "faint" }, "loading…")));
    return wrap;
  }

  function userPanel(s) {
    if (!s) return null;
    const wrap = h("div", {});
    wrap.appendChild(h("h2", {}, s.user));
    wrap.appendChild(h("div", { "data-facts": "" }, dl([
      ["Connected to", s.node],
      ["Login", s.login && s.login !== s.user ? s.login : null],
      ["Group", s.group],
      ["Protocol", s.proto],
      ["VPN address", s.addr],
      ["From", s.from],
      ["Since", ago(s.since)],
      ["Traffic", "↓ " + bytes(s.out) + " · ↑ " + bytes(s.in)],
      ["Now", "↓ " + rate(s.rate_out) + " · ↑ " + rate(s.rate_in)],
    ])));
    return wrap;
  }

  // History of a link from the node at one of its ends (this one if it can).
  async function loadHistory(l) {
    const box = document.getElementById("mesh-history");
    if (!l || !box) return;
    const self = map.nodes.find((x) => x.self);
    const owner = l.a === self.key || l.b === self.key ? self.key : l.a;
    const other = owner === l.a ? l.b : l.a;
    try {
      const r = await fetch("/admin/mesh/links?node=" + encodeURIComponent(owner), { credentials: "same-origin" });
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || r.statusText);
      const hist = (j.links || []).find((x) => x.key === other);
      if (!hist || hist.samples.length < 2) { box.replaceChildren(h("p", { class: "faint" }, "no history yet (a sample every 15 s)")); return; }
      const ss = hist.samples;
      const tp = [];
      for (let i = 1; i < ss.length; i++) {
        const dt = ss[i].t - ss[i - 1].t;
        const d = ss[i].rx + ss[i].tx - ss[i - 1].rx - ss[i - 1].tx;
        tp.push({ t: ss[i].t, v: dt > 0 && d >= 0 ? d / dt : 0 });
      }
      box.replaceChildren(
        chart("Round trip", ss.map((s) => ({ t: s.t, v: s.up ? s.rtt : null })), ms),
        chart("Loss", ss.map((s) => ({ t: s.t, v: s.up ? s.loss : null })), pct),
        chart("Traffic", tp, rate),
        h("p", { class: "faint small" }, "as " + (nodeByKey(owner) || {}).name + " measures it; gaps: link down"));
    } catch (e) {
      box.replaceChildren(h("p", { class: "faint" }, "not available: " + e.message));
    }
  }

  function chart(title, pts, fmt) {
    const w = 300, ht = 60;
    const vals = pts.filter((p) => p.v != null).map((p) => p.v);
    const max = Math.max(...vals, 0) || 1;
    const t0 = pts[0].t, t1 = pts[pts.length - 1].t || t0 + 1;
    const s = document.createElementNS(NS, "svg");
    s.setAttribute("viewBox", "0 0 " + w + " " + ht);
    s.setAttribute("class", "spark");
    let d = "", pen = false;
    for (const p of pts) {
      if (p.v == null) { pen = false; continue; }
      const x = ((p.t - t0) / Math.max(1, t1 - t0)) * w, y = ht - 4 - (p.v / max) * (ht - 8);
      d += (pen ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1);
      pen = true;
    }
    el("path", { d: d, class: "spark-line" }, s);
    const last = vals.length ? vals[vals.length - 1] : 0;
    return h("div", { class: "mt-8" }, h("div", { class: "row between small" }, h("span", {}, title),
      h("span", { class: "faint" }, "now " + fmt(last) + " · max " + fmt(max))), s);
  }

  // --- interaction ---
  function toSVG(ev) {
    const pt = svg.createSVGPoint();
    pt.x = ev.clientX; pt.y = ev.clientY;
    return pt.matrixTransform(svg.getScreenCTM().inverse());
  }
  svg.addEventListener("pointerdown", (ev) => {
    const g = ev.target.closest("[data-node]");
    if (!g) return;
    const key = g.getAttribute("data-node"), p = toSVG(ev);
    drag = { key, dx: placed[key].x - p.x, dy: placed[key].y - p.y, moved: false };
    svg.setPointerCapture(ev.pointerId);
  });
  svg.addEventListener("pointermove", (ev) => {
    if (!drag) return;
    const p = toSVG(ev);
    placed[drag.key] = { x: Math.max(R, Math.min(W - R, p.x + drag.dx)), y: Math.max(R, Math.min(H - R - 40, p.y + drag.dy)) };
    drag.moved = true;
    const n = nodeByKey(drag.key);
    if (n) n.pos = placed[drag.key];
    render();
  });
  svg.addEventListener("pointerup", () => {
    if (!drag) return;
    const d = drag;
    drag = null;
    if (!d.moved) { select("node", d.key); return; }
    const body = {};
    body[d.key] = placed[d.key];
    fetch("/admin/mesh/positions", { method: "POST", credentials: "same-origin", redirect: "manual",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfMeta ? csrfMeta.content : "" }, body: JSON.stringify(body) })
      .then((r) => {
        // A redirect here means the panel wants a fresh sign-in for changes.
        if (r.status !== 204) updated.textContent = "position not saved: " + (r.type === "opaqueredirect" ? "sign in again to change things" : r.status);
      })
      .catch(() => { updated.textContent = "position not saved"; });
  });
  svg.addEventListener("click", (ev) => {
    const l = ev.target.closest("[data-link]");
    if (l) { select("link", l.getAttribute("data-link")); return; }
    const u = ev.target.closest("[data-user]");
    if (u) { select("user", u.getAttribute("data-user")); return; }
    if (!ev.target.closest("[data-node]")) { selected = null; render(); panel.replaceChildren(h("p", { class: "faint" }, "Select a node, a link or a user.")); }
  });
  panel.addEventListener("click", (ev) => {
    const l = ev.target.closest("[data-select-link]");
    if (l) { ev.preventDefault(); select("link", l.getAttribute("data-select-link")); return; }
    const u = ev.target.closest("[data-select-user]");
    if (u) { ev.preventDefault(); select("user", u.getAttribute("data-select-user")); }
  });
  function select(kind, id) {
    selected = { kind, id };
    panel.replaceChildren();
    render();
  }

  // --- data ---
  let usersTimer = null;
  async function loadSessions() {
    try {
      const r = await fetch("/admin/mesh/sessions", { credentials: "same-origin" });
      const j = await r.json();
      sessions = j.sessions || [];
      sessionErrors = j.errors || {};
    } catch (_) { /* keep the last list */ }
    render();
  }
  usersBox.addEventListener("change", () => {
    clearInterval(usersTimer);
    if (usersBox.checked) {
      loadSessions();
      usersTimer = setInterval(loadSessions, 10000);
    } else {
      sessions = [];
      if (selected && selected.kind === "user") selected = null;
      render();
    }
  });

  let es = null;
  function connect() {
    es = new EventSource(svg.getAttribute("data-stream"));
    es.addEventListener("map", (ev) => {
      map = JSON.parse(ev.data);
      if (!drag) render();
    });
    es.onerror = () => { updated.textContent = "reconnecting…"; };
  }
  connect();
})();
