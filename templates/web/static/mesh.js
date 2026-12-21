// Mesh map: nodes, links, networks and users of the mesh, live (no inline scripts: strict CSP).
(function () {
  "use strict";
  const svg = document.getElementById("mesh-map");
  if (!svg) return;
  const panel = document.getElementById("mesh-panel");
  const usersBox = document.getElementById("mesh-users");
  const netsBox = document.getElementById("mesh-nets");
  const updated = document.getElementById("mesh-updated");
  const traceBtn = document.getElementById("mesh-trace");
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const NS = "http://www.w3.org/2000/svg";
  const hint = "Select a node, a link, a network or a user.";
  const W = 1000, H = 620, R = 30;

  let map = null;          // last map from the stream
  let sessions = [];       // users of all nodes (when shown)
  let sessionErrors = {};
  let selected = null;     // {kind: "node"|"link"|"user"|"net", id}
  const placed = {};       // key → {x, y}: where nodes are drawn now
  let netBoxes = {};       // prefix → {x, y, w, h}: where networks are drawn now
  let userPos = {};        // user id → {x, y}: where users are drawn now
  const userPaths = {};    // user id → {data} or {error}: the paths their ingress node told
  // The trace form and its last answer (kept while other things are selected).
  const trace = { node: "", client: "", dst: "", result: null, error: null, busy: false };
  const subjects = {};     // node key → {logins, sources} or {error}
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
  function isDefault(prefix) { return prefix === "0.0.0.0/0" || prefix === "::/0"; }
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
  // How a node's tie to a network is drawn, by what the network means here.
  const tieClass = { here: "self", active: "ok", balance: "ok", backup: "dash", down: "bad dash", rule: "off dot", acl: "off dot", host: "off dot" };
  function used(role) { return role === "here" || role === "active" || role === "balance"; }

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
    netBoxes = {};
    userPos = {};
    const boxes = netsBox.checked ? drawNetworks(svg) : null;
    const users = usersBox.checked ? drawUsers(svg) : null;
    highlightPaths(svg);
    if (boxes) svg.appendChild(boxes); // above the highlighted paths
    if (users) svg.appendChild(users);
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
    traceBtn.classList.toggle("primary", !!selected && selected.kind === "trace");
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
      const out = usersDir(p);
      const per = 9;
      list.forEach((s, i) => {
        const row = Math.floor(i / per), k = i % per, inRow = Math.min(per, list.length - row * per);
        const ring = R + 28 + (Math.sin(out) > 0.3 ? 34 : 0) + 16 * row;
        const a = out + (k - (inRow - 1) / 2) * 0.32;
        const x = p.x + ring * Math.cos(a), y = p.y + ring * Math.sin(a);
        const id = s.node + "|" + s.addr;
        userPos[id] = { x, y };
        const u = el("circle", { cx: x, cy: y, r: 6, class: "mu" + (selected && selected.kind === "user" && selected.id === id ? " sel" : ""), "data-user": id }, g);
        el("title", {}, u).textContent = s.user + " · " + s.proto + " · " + s.addr;
      });
    }
    return g;
  }

  // Users fan out on the side away from the middle of the map, where links rarely go.
  function usersDir(p) { return Math.atan2(p.y - H / 2, p.x - W / 2) || -Math.PI / 2; }
  function usersOf(n) { return usersBox.checked ? sessions.filter((s) => s.node === n.name).length : 0; }

  // Networks the nodes offer (not the internet: that is the exit badge), by prefix.
  function networks() {
    const out = new Map();
    for (const n of map.nodes) {
      for (const e of n.exports || []) {
        if (isDefault(e.prefix)) continue;
        if (!out.has(e.prefix)) out.set(e.prefix, []);
        out.get(e.prefix).push({ node: n, exp: e });
      }
    }
    return out;
  }
  function boxWidth(prefix) { return 18 + prefix.length * 7.7; }
  const BOX_H = 24;

  // The middle of the widest free sector around a node: away from its
  // links, its name (below) and its users.
  function freeDir(n) {
    const p = placed[n.key];
    const occ = [Math.PI / 2];
    for (const l of map.links) {
      if (l.a !== n.key && l.b !== n.key) continue;
      const q = placed[l.a === n.key ? l.b : l.a];
      if (q) occ.push(Math.atan2(q.y - p.y, q.x - p.x));
    }
    if (usersOf(n)) { const u = usersDir(p); occ.push(u - 0.9, u, u + 0.9); }
    const a = occ.map((x) => ((x % (2 * Math.PI)) + 2 * Math.PI) % (2 * Math.PI)).sort((x, y) => x - y);
    let best = -Math.PI / 2, gap = -1;
    for (let i = 0; i < a.length; i++) {
      const from = a[i], to = i + 1 < a.length ? a[i + 1] : a[0] + 2 * Math.PI;
      if (to - from > gap + 1e-6) { gap = to - from; best = (from + to) / 2; }
    }
    return best;
  }

  function clampBox(b) {
    b.x = Math.max(4, Math.min(W - 4 - b.w, b.x));
    b.y = Math.max(4, Math.min(H - 4 - b.h, b.y));
    return b;
  }

  // --- geometry for placing networks ---
  function segDist(px, py, x1, y1, x2, y2) {
    const dx = x2 - x1, dy = y2 - y1, l2 = dx * dx + dy * dy;
    const t = l2 ? Math.max(0, Math.min(1, ((px - x1) * dx + (py - y1) * dy) / l2)) : 0;
    return Math.hypot(px - x1 - t * dx, py - y1 - t * dy);
  }
  function segCross(a, b, c, d) {
    const o = (p, q, r) => Math.sign((q.x - p.x) * (r.y - p.y) - (q.y - p.y) * (r.x - p.x));
    return o(a, b, c) !== o(a, b, d) && o(c, d, a) !== o(c, d, b);
  }
  function segHitsBox(x1, y1, x2, y2, b, pad) {
    const l = b.x - pad, t = b.y - pad, r = b.x + b.w + pad, btm = b.y + b.h + pad;
    const inside = (x, y) => x >= l && x <= r && y >= t && y <= btm;
    if (inside(x1, y1) || inside(x2, y2)) return true;
    const a = { x: x1, y: y1 }, c = { x: x2, y: y2 };
    const corners = [{ x: l, y: t }, { x: r, y: t }, { x: r, y: btm }, { x: l, y: btm }];
    for (let i = 0; i < 4; i++) if (segCross(a, c, corners[i], corners[(i + 1) % 4])) return true;
    return false;
  }
  function boxesMeet(a, b, pad) {
    return a.x < b.x + b.w + pad && b.x < a.x + a.w + pad && a.y < b.y + b.h + pad && b.y < a.y + a.h + pad;
  }
  // How bad a box is at b, tied to the nodes in ties: links and ties it
  // covers, nodes (with their names) and boxes it meets, ties that cross nodes.
  function boxCost(b, ties) {
    let cost = 0;
    for (const l of map.links) {
      const p = placed[l.a], q = placed[l.b];
      if (p && q && segHitsBox(p.x, p.y, q.x, q.y, b, 4)) cost += 10;
    }
    const mx = b.x + b.w / 2, my = b.y + b.h / 2;
    for (const n of map.nodes) {
      const p = placed[n.key];
      if (!p) continue;
      if (boxesMeet(b, { x: p.x - R - 30, y: p.y - R, w: 2 * R + 60, h: 2 * R + 46 }, 4)) cost += 25;
      for (const t of ties) {
        if (t !== n.key && segDist(p.x, p.y, placed[t].x, placed[t].y, mx, my) < R + 4) cost += 8;
      }
    }
    for (const k in netBoxes) if (boxesMeet(b, netBoxes[k], 6)) cost += 25;
    if (b.x < 4 || b.y < 4 || b.x + b.w > W - 4 || b.y + b.h > H - 4) cost += 30;
    return cost;
  }

  // Where each network goes: one offered by a single node next to it, in
  // its free sector; one offered by several between them, where it covers
  // the least.
  function placeNetworks(nets) {
    const own = {}; // node key → prefixes
    const shared = [];
    for (const [prefix, by] of nets) {
      const at = by.filter((x) => placed[x.node.key]);
      if (at.length === 1) (own[at[0].node.key] = own[at[0].node.key] || []).push(prefix);
      else if (at.length > 1) shared.push([prefix, at.map((x) => x.node.key)]);
    }
    for (const key in own) {
      const n = nodeByKey(key), p = placed[key], list = own[key].sort();
      const a = freeDir(n);
      const c = Math.cos(a), s = Math.sin(a), gap = 6;
      if (Math.abs(c) >= 0.45) {
        // To the side: a column, its inner edge towards the node.
        const total = list.length * BOX_H + (list.length - 1) * gap;
        const ax = p.x + c * (R + 26), ay = p.y + s * (R + 26 + total / 2);
        list.forEach((prefix, i) => {
          const w = boxWidth(prefix);
          netBoxes[prefix] = clampBox({ x: c > 0 ? ax : ax - w, y: ay - total / 2 + i * (BOX_H + gap), w: w, h: BOX_H });
        });
      } else {
        // Above or below (below the name): rows of two.
        const rows = [];
        for (let i = 0; i < list.length; i += 2) rows.push(list.slice(i, i + 2));
        const ax = p.x + c * (R + 30);
        let y = s < 0 ? p.y - R - 22 - BOX_H : p.y + R + 50;
        if (s < 0) y -= (rows.length - 1) * (BOX_H + gap);
        for (const row of rows) {
          const ws = row.map(boxWidth), total = ws.reduce((x, v) => x + v, 0) + (row.length - 1) * gap;
          let x = ax - total / 2;
          row.forEach((prefix, i) => {
            netBoxes[prefix] = clampBox({ x: x, y: y, w: ws[i], h: BOX_H });
            x += ws[i] + gap;
          });
          y += BOX_H + gap;
        }
      }
    }
    shared.sort((x, y) => x[0].localeCompare(y[0]));
    for (const [prefix, keys] of shared) {
      let cx = 0, cy = 0;
      for (const k of keys) { cx += placed[k].x; cy += placed[k].y; }
      cx /= keys.length; cy /= keys.length;
      const w = boxWidth(prefix);
      let best = null, bestCost = Infinity;
      for (const d of [0, 40, 70, 100, 140, 190]) {
        for (let i = 0; i < (d ? 16 : 1); i++) {
          const a = (2 * Math.PI * i) / 16;
          const b = { x: cx + d * Math.cos(a) - w / 2, y: cy + d * Math.sin(a) - BOX_H / 2, w: w, h: BOX_H };
          const c = boxCost(b, keys) + d / 60;
          if (c < bestCost) { best = b; bestCost = c; }
        }
      }
      netBoxes[prefix] = clampBox(best);
    }
  }

  function drawNetworks(root) {
    const nets = networks();
    placeNetworks(nets);
    const ties = el("g", { class: "net-ties" }, root);
    const boxes = el("g", { class: "nets" }, root);
    for (const [prefix, by] of nets) {
      const b = netBoxes[prefix];
      if (!b) continue;
      const mx = b.x + b.w / 2, my = b.y + b.h / 2;
      for (const x of by) {
        const p = placed[x.node.key];
        if (!p) continue;
        const t = el("line", { x1: p.x, y1: p.y, x2: mx, y2: my, class: "tie " + (tieClass[x.exp.role] || "off dot") }, ties);
        el("title", {}, t).textContent = x.node.name + " offers " + prefix + ": " + (roles[x.exp.role] || ["", x.exp.role])[1];
      }
      const cls = by.some((x) => used(x.exp.role)) ? "ok" : by.some((x) => x.exp.role === "backup") ? "" :
        by.every((x) => x.exp.role === "down") ? "bad" : "off";
      const g = el("g", { class: "mnet " + cls + (selected && selected.kind === "net" && selected.id === prefix ? " sel" : ""),
        transform: "translate(" + b.x + "," + b.y + ")", "data-net": prefix }, boxes);
      el("rect", { width: b.w, height: b.h, rx: 7 }, g);
      const t = el("text", { x: b.w / 2, y: 16.5 }, g);
      t.textContent = prefix;
      el("title", {}, g).textContent = prefix + " · offered by " + by.map((x) => x.node.name).join(", ");
    }
    return boxes;
  }

  // The way from this node to another, as lines between nodes.
  function drawPath(g, n) {
    const self = map.nodes.find((x) => x.self);
    if (!self || !n || n.self || !n.path) return;
    drawHops(g, self, n.path, "path", {});
  }
  // Lines from node `from` along the named hops; drawn marks segments done
  // (a segment in use is not drawn again as a backup).
  function drawHops(g, from, hops, cls, drawn) {
    let prev = from;
    for (const hop of hops) {
      const hn = nodeByName(hop);
      if (!hn || !placed[hn.key] || !placed[prev.key]) break;
      const id = [prev.key, hn.key].sort().join("|");
      if (!drawn[id] || (drawn[id] !== "path" && cls === "path")) {
        const a = placed[prev.key], b = placed[hn.key];
        el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: cls }, g);
        drawn[id] = cls;
      }
      prev = hn;
    }
    return prev;
  }

  // The selected user's ways: to their node, then on from it.
  function drawUserPaths(root) {
    const id = selected.id, s = sessions.find((x) => x.node + "|" + x.addr === id);
    const up = userPaths[id] && userPaths[id].data;
    const ingress = s && nodeByName(s.node);
    if (!ingress || !placed[ingress.key]) return;
    const g = el("g", { class: "paths" }, root);
    const u = userPos[id], ip = placed[ingress.key];
    if (u) el("line", { x1: u.x, y1: u.y, x2: ip.x, y2: ip.y, class: "path" }, g);
    if (up) drawWays(g, ingress, up);
  }
  // The ways of a client of node `ingress`: through the mesh to every exit
  // (in use dotted, backups dashed), internet exits ringed, on to the networks.
  function drawWays(g, ingress, up) {
    const pathOf = {};
    for (const e of up.exits || []) pathOf[e.node.toLowerCase()] = e.self ? [] : e.path || [];
    const drawn = {};
    const ring = (n, cls) => { if (n && placed[n.key]) el("circle", { cx: placed[n.key].x, cy: placed[n.key].y, r: R + 7, class: "exit-ring " + cls }, g); };
    // Backups first, so the ways in use are drawn over them.
    for (const pass of ["backup", "path"]) {
      for (const r of up.routes || []) {
        const names = pass === "path" ? (r.exit ? [r.exit] : []) : r.backups || [];
        for (const name of names) {
          const hops = pathOf[name.toLowerCase()];
          if (!hops) continue;
          const end = hops.length ? drawHops(g, ingress, hops, pass === "path" ? "path" : "path backup", drawn) : ingress;
          if (r.internet) ring(end, pass);
          const b = r.prefix && netBoxes[r.prefix];
          if (b && end && placed[end.key]) {
            const p = placed[end.key];
            el("line", { x1: p.x, y1: p.y, x2: b.x + b.w / 2, y2: b.y + b.h / 2, class: pass === "path" ? "path" : "path backup" }, g);
          }
        }
      }
    }
  }

  // The selected node's or network's way through the mesh.
  function highlightPaths(root) {
    if (!selected) return;
    if (selected.kind === "trace") {
      drawTrace(root);
    } else if (selected.kind === "user") {
      drawUserPaths(root);
    } else if (selected.kind === "node") {
      drawPath(el("g", { class: "paths" }, root), nodeByKey(selected.id));
    } else if (selected.kind === "net") {
      const b = netBoxes[selected.id];
      const g = el("g", { class: "paths" }, root);
      for (const x of networks().get(selected.id) || []) {
        if (!used(x.exp.role)) continue;
        drawPath(g, x.node);
        const p = placed[x.node.key];
        if (b && p) el("line", { x1: p.x, y1: p.y, x2: b.x + b.w / 2, y2: b.y + b.h / 2, class: "path" }, g);
      }
    }
  }

  // --- panel ---
  function renderPanel() {
    if (!selected) return;
    if (selected.kind === "trace") {
      if (!panel.querySelector("#trace-form")) { panel.replaceChildren(tracePanel()); showTraceResult(); loadSubjects(); }
      return;
    }
    let body = null;
    if (selected.kind === "node") body = nodePanel(nodeByKey(selected.id));
    else if (selected.kind === "link") body = linkPanel(map.links.find((l) => l.a + "|" + l.b === selected.id));
    else if (selected.kind === "user") body = userPanel(sessions.find((s) => s.node + "|" + s.addr === selected.id));
    else if (selected.kind === "net") body = netPanel(selected.id);
    if (!body) { selected = null; panel.replaceChildren(h("p", { class: "faint" }, hint)); return; }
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
      const name = isDefault(e.prefix) ? h("span", { class: "mono" }, "internet") : h("a", { href: "#", class: "mono", "data-select-net": e.prefix }, e.prefix);
      facts.appendChild(h("div", { class: "row mt-4" }, name, " ",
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

  function netPanel(prefix) {
    const by = networks().get(prefix);
    if (!by) return null;
    const self = map.nodes.find((x) => x.self);
    const inUse = by.filter((x) => used(x.exp.role));
    const wrap = h("div", {});
    const head = by.some((x) => x.exp.role === "here") ? pill("ok", "offered here") :
      inUse.length ? pill("ok", "reachable") : by.some((x) => x.exp.role === "backup") ? pill("warn", "backups only") : pill("", "not used here");
    wrap.appendChild(h("h2", {}, h("span", { class: "mono" }, prefix), " ", head));
    const facts = h("div", { "data-facts": "" });
    const via = inUse.filter((x) => x.exp.role !== "here").map((x) => {
      const n = x.node;
      return !n.reachable ? n.name + " (unreachable)" : n.hops === 1 ? n.name + " (direct link)" : self.name + " → " + n.path.join(" → ");
    });
    const rule = by.map((x) => x.exp.rule).find((r) => r);
    facts.appendChild(dl([
      ["From here", by.some((x) => x.exp.role === "here") ? "this node's own network" : via.length ? via.join("; ") :
        "not through the mesh: " + (by.every((x) => x.exp.role === "host") ? "this node's own routes" : "no exporter is in use")],
      ["Clients", inUse.length > 1 ? "shared over " + inUse.map((x) => x.node.name).join(", ") + " (each client stays on one)" : null],
      ["Rule", rule ? h("span", { class: "mono" }, rule) : null],
    ]));
    facts.appendChild(h("h3", { class: "mt-16" }, "Offered by"));
    for (const x of by) {
      const r = roles[x.exp.role] || ["", x.exp.role];
      facts.appendChild(h("div", { class: "row mt-4" }, h("a", { href: "#", class: "nowrap", "data-select-node": x.node.key }, x.node.name), " ",
        pill(r[0], r[1], x.exp.rule ? "rule: " + x.exp.rule : ""),
        x.node.self ? null : h("span", { class: "faint small" }, " " + (x.node.reachable ? (x.node.hops === 1 ? "direct" : x.node.hops + " hops") : "unreachable"))));
    }
    facts.appendChild(h("div", { class: "row mt-8" }, h("a", { href: "#", class: "small", "data-trace-net": prefix }, "Trace to it…")));
    wrap.appendChild(facts);
    return wrap;
  }

  function userPanel(s) {
    if (!s) return null;
    const wrap = h("div", {});
    wrap.appendChild(h("h2", {}, s.user));
    const facts = h("div", { "data-facts": "" });
    wrap.appendChild(facts);
    facts.appendChild(dl([
      ["Connected to", s.node],
      ["Login", s.login && s.login !== s.user ? s.login : null],
      ["Group", s.group],
      ["Protocol", s.proto],
      ["VPN address", s.addr],
      ["From", s.from],
      ["Since", ago(s.since)],
      ["Traffic", "↓ " + bytes(s.out) + " · ↑ " + bytes(s.in)],
      ["Now", "↓ " + rate(s.rate_out) + " · ↑ " + rate(s.rate_in)],
    ]));
    const got = userPaths[s.node + "|" + s.addr];
    facts.appendChild(h("h3", { class: "mt-16" }, "Routes"));
    if (!got) { facts.appendChild(h("p", { class: "faint" }, "asking " + s.node + "…")); return wrap; }
    if (got.error) { facts.appendChild(h("p", { class: "faint" }, "not available: " + got.error)); return wrap; }
    const up = got.data;
    routeRows(up, facts);
    facts.appendChild(h("div", { class: "row mt-8" }, h("a", { href: "#", class: "small", "data-trace-user": s.node + "|" + s.addr }, "Trace a destination for this user…")));
    facts.appendChild(h("h3", { class: "mt-16" }, "Traffic by exit"));
    if (up.usage_error) facts.appendChild(h("p", { class: "faint" }, "not counted: " + up.usage_error));
    for (const e of up.exits) {
      const n = nodeByName(e.node);
      const name = n && !e.self ? h("a", { href: "#", "data-select-node": n.key }, e.node) : h("span", {}, e.node);
      facts.appendChild(h("div", { class: "row mt-4" }, name,
        h("span", { class: "faint small" }, (e.iface ? " " + e.iface : "") + " · ↓ " + bytes(e.in) + " · ↑ " + bytes(e.out))));
    }
    facts.appendChild(h("p", { class: "faint small mt-8" }, "counted at " + up.node + " since the session started (idle an hour: forgotten)"));
    return wrap;
  }

  // The routes of a client's ways (a user's paths, a trace without a destination).
  function routeRows(up, facts) {
    if (!up.routes.length) facts.appendChild(h("p", { class: "faint" }, "none: nothing to reach through the mesh"));
    const exitOf = {};
    for (const e of up.exits) exitOf[e.node.toLowerCase()] = e;
    const way = (name) => {
      const e = exitOf[name.toLowerCase()];
      if (!e || e.self) return up.node;
      return !e.reachable ? "unreachable" : [up.node].concat(e.path || []).join(" → ");
    };
    for (const r of up.routes) {
      let nets = r.internet && !(r.networks || []).length ? "internet" : !r.prefix ? "other private networks" : (r.networks || []).join(", ");
      const row = h("div", { class: "route mt-8" });
      const head = h("div", { class: "row" }, h("span", { class: "mono" }, nets), " ");
      if (r.drop) head.appendChild(pill("bad", "dropped", "no usable exit"));
      else head.appendChild(pill("ok", r.host ? (r.via ? "via " + r.via : "this node's routes") : r.exit));
      row.appendChild(head);
      const notes = [];
      if (!r.drop && !r.host) notes.push(way(r.exit));
      if (r.backups && r.backups.length) notes.push("then " + r.backups.join(", "));
      if (r.rule) notes.push("rule " + r.rule);
      if (r.denied && r.denied.length) notes.push("never " + r.denied.join(", "));
      if (!r.prefix && r.networks.length) notes.push(r.networks.slice(0, 4).join(", ") + (r.networks.length > 4 ? " +" + (r.networks.length - 4) + " more" : ""));
      if (notes.length) row.appendChild(h("div", { class: "faint small" }, notes.join(" · ")));
      facts.appendChild(row);
    }
  }

  // A user's paths, from the node they are connected to.
  async function loadUserPaths(id) {
    const s = sessions.find((x) => x.node + "|" + x.addr === id);
    const n = s && nodeByName(s.node);
    if (!n) return;
    try {
      const r = await fetch("/admin/mesh/user?node=" + encodeURIComponent(n.key) + "&addr=" + encodeURIComponent(s.addr), { credentials: "same-origin" });
      const j = await r.json();
      userPaths[id] = r.ok ? { data: j } : { error: j.error || r.statusText };
    } catch (e) {
      userPaths[id] = { error: e.message };
    }
    if (selected && selected.kind === "user" && selected.id === id) render();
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

  // --- trace ---
  // What the ingress node decides for one client and destination, and what
  // the exits say they do with it.
  function drawTrace(root) {
    const t = trace.result;
    const ingress = t && nodeByName(t.node);
    if (!ingress || !placed[ingress.key]) return;
    const g = el("g", { class: "paths" }, root);
    const p0 = placed[ingress.key];
    el("circle", { cx: p0.x, cy: p0.y, r: R + 12, class: "exit-ring start" }, g);
    if (t.ways) { drawWays(g, ingress, t.ways); return; }
    const drawn = {};
    const internet = t.prefix === "0.0.0.0/0";
    for (const pass of ["backup", "path"]) {
      for (const e of t.exits || []) {
        const use = e.role === "in use" || e.role === "shares";
        if (e.role === "bypassed" || (pass === "path") !== use) continue;
        const cls = pass === "path" ? "path" : "path backup";
        const end = e.self || e.hop ? ingress : drawHops(g, ingress, e.path || [], cls, drawn);
        if (!end || !placed[end.key]) continue;
        const p = placed[end.key];
        if (internet) { el("circle", { cx: p.x, cy: p.y, r: R + 7, class: "exit-ring " + pass }, g); continue; }
        const b = t.prefix && netBoxes[t.prefix];
        if (b) el("line", { x1: p.x, y1: p.y, x2: b.x + b.w / 2, y2: b.y + b.h / 2, class: cls }, g);
      }
    }
  }

  function tracePanel() {
    const wrap = h("div", {});
    wrap.appendChild(h("h2", {}, "Trace"));
    const nodeSel = h("select", { id: "trace-node" });
    const nodes = map.nodes.filter((n) => n.self || n.reachable).sort((a, b) => (a.self ? -1 : b.self ? 1 : a.name.localeCompare(b.name)));
    if (!trace.node || !nodes.some((n) => n.key === trace.node)) trace.node = nodes.length ? nodes[0].key : "";
    for (const n of nodes) {
      const o = h("option", { value: n.key }, n.name + (n.self ? " (this node)" : ""));
      if (n.key === trace.node) o.selected = true;
      nodeSel.appendChild(o);
    }
    const client = h("input", { id: "trace-client", list: "trace-clients", placeholder: "any client without group rules", autocomplete: "off", spellcheck: "false" });
    client.value = trace.client;
    const dst = h("input", { id: "trace-dst", placeholder: "address, network or host name", autocomplete: "off", spellcheck: "false" });
    dst.value = trace.dst;
    wrap.appendChild(h("form", { id: "trace-form" },
      h("div", { class: "field" }, h("label", { for: "trace-node" }, "From node"), nodeSel,
        h("div", { class: "faint small mt-4" }, "where the client is connected or routed to")),
      h("div", { class: "field" }, h("label", { for: "trace-client" }, "Client"), client, h("datalist", { id: "trace-clients" }),
        h("div", { class: "faint small mt-4", id: "trace-client-hint" }, "a VPN login of that node, or the address of a host routed through it")),
      h("div", { class: "field" }, h("label", { for: "trace-dst" }, "Destination"), dst,
        h("div", { class: "faint small mt-4" }, "empty: every way of the client")),
      h("button", { type: "submit", class: "btn small primary" }, "Trace")));
    wrap.appendChild(h("div", { id: "trace-result", class: "mt-16", "aria-live": "polite" }));
    return wrap;
  }

  async function loadSubjects() {
    const key = trace.node;
    if (!key) return;
    if (!subjects[key]) {
      try {
        const r = await fetch("/admin/mesh/subjects?node=" + encodeURIComponent(key), { credentials: "same-origin" });
        const j = await r.json();
        subjects[key] = r.ok ? j : { error: j.error || r.statusText };
      } catch (e) {
        subjects[key] = { error: e.message };
      }
    }
    const list = document.getElementById("trace-clients"), hint = document.getElementById("trace-client-hint");
    if (!list || trace.node !== key) return;
    const s = subjects[key];
    list.replaceChildren(...(s.logins || []).map((l) => h("option", { value: l })));
    if (s.error) hint.textContent = "its logins are not available: " + s.error;
    else hint.textContent = (s.logins.length ? s.logins.length + " VPN login" + (s.logins.length > 1 ? "s" : "") : "no VPN logins") +
      (s.sources.length ? "; routed hosts: " + s.sources.join(", ") : "") + " · or empty: a client without group rules";
  }

  async function runTrace() {
    const c = trace.client.trim();
    const q = new URLSearchParams({ node: trace.node, dst: trace.dst.trim() });
    if (/^\d+\.\d+\.\d+\.\d+$/.test(c)) q.set("host", c);
    else if (c) q.set("login", c);
    trace.busy = true;
    trace.result = trace.error = null;
    showTraceResult();
    render();
    try {
      const r = await fetch("/admin/mesh/trace?" + q.toString(), { credentials: "same-origin" });
      const j = await r.json();
      if (r.ok) trace.result = j; else trace.error = j.error || r.statusText;
    } catch (e) {
      trace.error = e.message;
    }
    trace.busy = false;
    showTraceResult();
    render();
  }

  const traceRoles = { "in use": ["ok", "in use"], shares: ["ok", "shares the clients"], backup: ["", "backup"],
    waiting: ["warn", "back, waiting out the failback hold"], down: ["bad", "down"], bypassed: ["", "not used: a host route wins"] };

  function showTraceResult() {
    const box = document.getElementById("trace-result");
    if (!box) return;
    if (trace.busy) { box.replaceChildren(h("p", { class: "faint" }, "asking " + ((nodeByKey(trace.node) || {}).name || "the node") + "…")); return; }
    if (trace.error) { box.replaceChildren(h("p", { class: "faint" }, "not traced: " + trace.error)); return; }
    const t = trace.result;
    if (!t) { box.replaceChildren(); return; }
    const out = h("div", {});
    if (t.ways) {
      out.appendChild(h("h3", {}, "Every way of " + t.subject + " from " + t.node));
      routeRows(t.ways, out);
      box.replaceChildren(out);
      return;
    }
    let verdict;
    if (t.kind === "drop") verdict = pill("bad", "dropped", "no usable exit");
    else if (t.shared && t.shared.length) verdict = pill("ok", "shared: " + t.shared.join(", "));
    else if (t.kind === "host") verdict = pill("ok", t.node + "'s own routes");
    else if (t.kind === "node") verdict = pill("ok", "node " + t.exit);
    else verdict = pill("ok", (t.via ? "via " + t.via : "exit " + t.exit));
    out.appendChild(h("div", { class: "row" }, h("span", { class: "mono" }, t.dst), t.name ? h("span", { class: "faint small" }, " " + t.name) : null, " ",
      t.access === "blocked" ? pill("bad", "blocked", "not in the client's vpnRoutes") : null, " ", verdict));
    const inUse = (t.exits || []).find((e) => e.role === "in use");
    const isNet = t.prefix && !isDefault(t.prefix) && netBoxes[t.prefix];
    out.appendChild(dl([
      ["Client", t.subject],
      ["Access", t.access === "allowed" ? "allowed by " + t.network : t.access === "blocked" ? "blocked: in none of its networks" : null],
      ["Network", !t.prefix ? (t.kind === "host" ? "none of the mesh" : null) : isDefault(t.prefix) ? "internet" :
        isNet ? h("a", { href: "#", class: "mono", "data-select-net": t.prefix }, t.prefix) : h("span", { class: "mono" }, t.prefix)],
      ["Rule", t.rule ? h("span", {}, h("span", { class: "mono" }, t.rule), h("span", { class: "faint small" }, " " + (t.rule_from === "gateway" ? "TUNNEL_POLICY" : t.rule_from))) :
        t.kind === "mesh" || t.kind === "internet" || t.kind === "drop" ? "none (default)" : null],
      ["Path", inUse && !inUse.self && !inUse.hop ? (inUse.reachable ? [t.node].concat(inUse.path || []).join(" → ") : "none now") : null],
      ["Never", t.denied && t.denied.length ? t.denied.join(", ") : null],
    ]));
    if ((t.exits || []).length) {
      out.appendChild(h("h3", { class: "mt-16" }, "Exits"));
      for (const e of t.exits) {
        const r = traceRoles[e.role] || ["", e.role];
        const n = nodeByName(e.node);
        const name = n && !e.self && !e.hop ? h("a", { href: "#", class: "nowrap", "data-select-node": n.key }, e.node) : h("span", { class: "nowrap" }, e.node);
        const way = e.self ? "this node" : e.hop ? "of " + t.node + "'s host" : !e.reachable ? "unreachable" : (e.path || []).length > 1 ? (e.path.length) + " hops" : "direct";
        out.appendChild(h("div", { class: "row mt-4" }, name, " ", pill(r[0], r[1]), h("span", { class: "faint small" }, " " + way)));
      }
    }
    out.appendChild(h("h3", { class: "mt-16" }, "How " + t.node + " decides"));
    const ol = h("ol", { class: "trace-steps small" });
    for (const st of t.steps || []) ol.appendChild(h("li", {}, st));
    out.appendChild(ol);
    if ((t.delivery || []).length) {
      out.appendChild(h("h3", { class: "mt-16" }, "At the exit"));
      for (const d of t.delivery) {
        const row = h("div", { class: "route mt-8" });
        row.appendChild(h("div", { class: "row" }, h("span", {}, d.node), " ",
          d.error ? pill("warn", "not asked") : d.accepts ? pill("ok", "takes it") : pill("bad", "refuses it")));
        const r = d.route || {};
        let note = d.error ? d.error : !d.accepts ? d.reason : d.export ? "offers " + (isDefault(d.export) ? "the internet" : d.export) : "";
        if (!d.error) {
          const where = r.error ? (r.prefix ? "route " + r.prefix + " is " + r.error : "no route: " + r.error) :
            "sends it " + (r.via ? "via " + r.via + " " : "") + "on " + r.dev + " (" + r.prefix + ")";
          note = (note ? note + " · " : "") + where;
        }
        row.appendChild(h("div", { class: "faint small" }, note));
        out.appendChild(row);
      }
    }
    box.replaceChildren(out);
  }

  function openTrace(opts) {
    if (opts) Object.assign(trace, opts, { result: null, error: null });
    selected = { kind: "trace", id: "" };
    panel.replaceChildren();
    render();
    if (opts && opts.run) { delete trace.run; runTrace(); }
  }
  traceBtn.addEventListener("click", () => {
    if (selected && selected.kind === "trace") { selected = null; render(); panel.replaceChildren(h("p", { class: "faint" }, hint)); return; }
    if (map) openTrace();
  });
  panel.addEventListener("submit", (ev) => {
    if (ev.target.id !== "trace-form") return;
    ev.preventDefault();
    trace.node = document.getElementById("trace-node").value;
    trace.client = document.getElementById("trace-client").value;
    trace.dst = document.getElementById("trace-dst").value;
    runTrace();
  });
  panel.addEventListener("change", (ev) => {
    if (ev.target.id === "trace-node") { trace.node = ev.target.value; loadSubjects(); }
  });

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
    const nt = ev.target.closest("[data-net]");
    if (nt) { select("net", nt.getAttribute("data-net")); return; }
    if (!ev.target.closest("[data-node]") && !(selected && selected.kind === "trace")) { selected = null; render(); panel.replaceChildren(h("p", { class: "faint" }, hint)); }
  });
  panel.addEventListener("click", (ev) => {
    const tu = ev.target.closest("[data-trace-user]");
    if (tu) {
      ev.preventDefault();
      const s = sessions.find((x) => x.node + "|" + x.addr === tu.getAttribute("data-trace-user")), n = s && nodeByName(s.node);
      if (n) { openTrace({ node: n.key, client: s.login || s.user, dst: "" }); const d = document.getElementById("trace-dst"); if (d) d.focus(); }
      return;
    }
    const tn = ev.target.closest("[data-trace-net]");
    if (tn) { ev.preventDefault(); openTrace({ dst: tn.getAttribute("data-trace-net"), run: true }); return; }
    const l = ev.target.closest("[data-select-link]");
    if (l) { ev.preventDefault(); select("link", l.getAttribute("data-select-link")); return; }
    const u = ev.target.closest("[data-select-user]");
    if (u) { ev.preventDefault(); select("user", u.getAttribute("data-select-user")); return; }
    const nt = ev.target.closest("[data-select-net]");
    if (nt) { ev.preventDefault(); select("net", nt.getAttribute("data-select-net")); return; }
    const n = ev.target.closest("[data-select-node]");
    if (n) { ev.preventDefault(); select("node", n.getAttribute("data-select-node")); }
  });
  function select(kind, id) {
    selected = { kind, id };
    panel.replaceChildren();
    render();
    if (kind === "user") loadUserPaths(id);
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
    if (selected && selected.kind === "user") loadUserPaths(selected.id);
  }
  // The toggles are remembered in this browser.
  function remember(box, name, def) {
    let v = null;
    try { v = localStorage.getItem("mesh." + name); } catch (_) { /* storage off */ }
    box.checked = v == null ? def : v === "1";
    box.addEventListener("change", () => { try { localStorage.setItem("mesh." + name, box.checked ? "1" : "0"); } catch (_) { /* storage off */ } });
  }
  remember(netsBox, "nets", true);
  remember(usersBox, "users", false);
  netsBox.addEventListener("change", () => {
    if (!netsBox.checked && selected && selected.kind === "net") { selected = null; panel.replaceChildren(h("p", { class: "faint" }, hint)); }
    render();
  });
  function usersChanged() {
    clearInterval(usersTimer);
    if (usersBox.checked) {
      loadSessions();
      usersTimer = setInterval(loadSessions, 10000);
    } else {
      sessions = [];
      if (selected && selected.kind === "user") selected = null;
      render();
    }
  }
  usersBox.addEventListener("change", usersChanged);
  if (usersBox.checked) usersChanged();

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
