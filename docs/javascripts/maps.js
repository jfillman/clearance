/* The interactive maps (DOC-23). Plain JavaScript, no framework, no network: what a reader types stays in this browser.
   The page holds every step as a numbered list (tools/docs/maps.py writes it) and the same data as JSON (tools/docs/hooks_maps.py
   puts it there). With JavaScript off the list is all there is. Here the map is drawn from the data, and the list moves into a
   fold under it. A second map is a second data file; nothing below names a part, a step or a setting.
   Keyboard: every part of the map, every route and every field is reached with Tab; Enter or Space opens a part. */
(function () {
  "use strict";
  var SVG = "http://www.w3.org/2000/svg", TOKEN = /\[\[(\w+)\]\]/g;

  /* el("p", {class: "x", onclick: f}, child, "text", ...): text is always text, never HTML. */
  function el(tag, attrs) {
    var svg = /^(svg|g|rect|text|path|circle)$/.test(tag), n = svg ? document.createElementNS(SVG, tag) : document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      var v = attrs[k];
      if (v === false || v === null || v === undefined) return;
      if (k.slice(0, 2) === "on") n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    });
    add(n, Array.prototype.slice.call(arguments, 2));
    return n;
  }
  function add(n, kids) {
    kids.forEach(function (c) {
      if (Array.isArray(c)) add(n, c);
      else if (c !== null && c !== undefined && c !== false) n.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
    });
  }
  function put(n) { n.textContent = ""; add(n, Array.prototype.slice.call(arguments, 1)); }

  function build(box, D) {
    var store = "clr-map-" + D.id, saved = { answers: {}, done: {}, left: {} };
    try {
      var old = JSON.parse(localStorage.getItem(store) || "{}");
      ["answers", "done", "left"].forEach(function (k) { if (old[k] && typeof old[k] === "object") saved[k] = old[k]; });
    } catch (e) { /* no storage: the answers last until the page is closed */ }
    function save() { try { localStorage.setItem(store, JSON.stringify(saved)); } catch (e) { /* as above */ } }

    /* Where the reader is: a route and a step; or one part, opened from the map; or the end. */
    var route = D.chain[0], at = 0, part = null, ended = false, tab = 0;
    var order = [D.first].concat(D.chain, D.later), owner = {}, firstUse = {};
    order.forEach(function (r) { D.routes[r].steps.forEach(function (s) { (s.puts || []).forEach(function (p) { owner[p] = s; }); }); });
    D.chain.forEach(function (r) { D.routes[r].steps.forEach(function (s) { (s.fields || []).forEach(function (f) { firstUse[f] = firstUse[f] || r; }); }); });

    function steps(r) { return D.routes[r || route].steps; }
    function step() { return steps()[at]; }
    function given(k) { var v = saved.answers[k]; return typeof v === "string" && v.trim() ? v.trim() : ""; }
    function value(k) { return given(k) || D.fields[k].example; }
    function plain(text) { return text.replace(TOKEN, function (m, k) { return value(k); }); }
    /* The text with each answer marked: the reader's own, or still the example. */
    function marked(text) {
      return text.split(/(\[\[\w+\]\])/).map(function (piece) {
        var m = /^\[\[(\w+)\]\]$/.exec(piece);
        return m ? el("b", { class: given(m[1]) ? "clr-mine" : "clr-example" }, value(m[1])) : piece;
      });
    }
    function count(r) { return steps(r).filter(function (s) { return saved.done[s.id]; }).length; }
    function complete() { return D.chain.every(function (r) { return count(r) === steps(r).length; }); }
    function left(s) { return !!(s && s.optional && saved.left[s.id]); }

    function copyButton(source) {
      return el("button", { type: "button", class: "clr-copy", onclick: function (e) {
        var b = e.currentTarget, say = function (t) { b.textContent = t; setTimeout(function () { b.textContent = "Copy"; }, 1600); };
        var choose = function () {
          var r = document.createRange(); r.selectNodeContents(source);
          getSelection().removeAllRanges(); getSelection().addRange(r); say("Selected");
        };
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(source.textContent).then(function () { say("Copied"); }, choose);
        else choose();
      } }, "Copy");
    }
    function code(kids, label, cls) {
      var pre = el("pre", { class: cls || null, tabindex: "0", role: "region", "aria-label": label }, kids);
      return el("div", { class: "clr-code" }, pre, copyButton(pre));
    }

    /* ---- the files: [{text, step, class}] in the file's order; a key that parts share stands once (maps.py, file_text) */
    function lines(parts) {
      var out = [], path = function (p) { return p.under ? p.under.split(".") : []; };
      (function nest(some, depth) {
        var seen = {}, ind = new Array(depth + 1).join("  ");
        some.forEach(function (p) {
          var key = path(p)[depth];
          if (key === undefined) { out.push({ text: p.text.replace(/\n$/, "").split("\n").map(function (l) { return ind + l; }).join("\n"), id: p.id }); return; }
          if (seen[key]) return;
          seen[key] = true;
          var same = some.filter(function (q) { return path(q)[depth] === key; });
          out.push({ text: ind + key + ":", ids: same.map(function (q) { return q.id; }) });
          nest(same, depth + 1);
        });
      })(parts, 0);
      return out;
    }
    function reached(id) { var s = owner[id]; return saved.done[s.id] || (!part && !ended && s === step()); }
    function fileParts(f) { return f.parts.filter(function (p) { return !left(owner[p.id]); }); }
    function fileView(f) {
      var out = [];
      lines(fileParts(f)).forEach(function (l, i) {
        var on = l.ids ? l.ids.some(reached) : reached(l.id);
        var now = !part && !ended && (l.ids || [l.id]).some(function (id) { return owner[id] === step(); });
        out.push(i ? "\n" : "", el("span", { class: now ? "clr-now" : on ? null : "clr-pale" }, marked(l.text)));
      });
      return out;
    }
    function stepFile(s) {
      var found = null;
      D.files.forEach(function (f) { if (f.parts.some(function (p) { return (s.puts || []).indexOf(p.id) >= 0; })) found = f; });
      return found;
    }

    /* ---- the disk calculator */
    function num(k) { return Math.max(0, Number(value(k).replace(/[^0-9.]/g, "")) || 0); }
    function short(n) { return n >= 10 ? Math.round(n).toLocaleString("en-US") : n.toFixed(1); }
    function sizes() {
      var day = Object.keys(D.disk.records).reduce(function (sum, k) { return sum + num(k) * D.disk.records[k]; }, 0);
      return { day: day, gb: day * 365 * D.disk.postgres / 1e9, ledger: day * 365 * D.disk.ledger / 1e9, full: day ? D.disk.starts / (day * D.disk.postgres) : 0 };
    }
    function diskView() {
      var s = sizes();
      return [
        el("div", { class: "clr-sums" },
          el("p", {}, el("strong", {}, short(s.gb) + " GB"), " of Postgres a year"),
          el("p", {}, el("strong", {}, short(s.ledger) + " GB"), " of ledger volume a year")),
        el("p", { class: "clr-care" }, s.day
          ? "That is " + Math.round(s.day).toLocaleString("en-US") + " records a day. The database that the chart can make for you starts with 2Gi, and would be full in about " +
            Math.max(1, Math.round(s.full)).toLocaleString("en-US") + " days: set cnpg.storage.size."
          : "Enter your daily numbers.")];
    }

    /* ---- the prompt: only what the reader has filled in. An example is not an answer, and the prompt's rules refuse one. */
    function promptView(s) {
      var said = Object.keys(D.fields).filter(function (k) { return given(k) && !D.fields[k].number; }).map(function (k) { return "- " + plain(D.fields[k].label) + ": " + given(k); });
      if (D.disk && Object.keys(D.disk.records).some(given)) said.push("- Expected growth of Postgres: about " + short(sizes().gb) + " GB a year");
      return s.prompt.replace("[[answers]]", function () { return said.length ? said.join("\n") : "(none yet)"; });
    }

    /* ---- the page's pieces */
    var bar = el("div", { class: "clr-routes", role: "group", "aria-label": "Routes" });
    var map = el("div", { class: "clr-chart-map" }), panel = el("section", { class: "clr-chart-panel", "aria-label": "The step" });
    var tip = el("div", { class: "clr-chart-tip", "aria-hidden": "true" });
    var sofar = el("p", { role: "status" }), tabs = el("div", { class: "clr-tabs", role: "group", "aria-label": "The files" }), file = el("div", {});
    var live = [];   // what changes while the reader types, as functions

    function go(r, i) {
      route = r; part = null; ended = false;
      var n = steps(r).length, next = steps(r).findIndex(function (s) { return !saved.done[s.id]; });
      at = i !== undefined ? i : D.chain.indexOf(r) >= 0 && next > 0 ? next : 0;
      at = Math.min(at, n - 1);
      moved();
    }
    function moved() {
      var f = stepFile(step());
      if (f) tab = D.files.indexOf(f);
      else if (D.chain.indexOf(route) >= 0) tab = D.chain.indexOf(route) === D.chain.length - 1 ? D.files.length - 1 : 0;
      history.replaceState(null, "", "#" + route + (at ? "/" + step().id : ""));
    }
    function heading() { var h = panel.querySelector("h2"); if (h) h.focus(); }

    function drawRoutes() {
      function button(r, kids) {
        return el("button", { type: "button", "data-route": r, "aria-pressed": String(!part && !ended && r === route),
          onclick: function () { go(r); draw(); bar.querySelector('[data-route="' + r + '"]').focus(); } }, kids || D.routes[r].title);
      }
      put(bar,
        el("div", { class: "clr-routes-first" }, el("span", {}, "The quick way"), el("div", {}, button(D.first))),
        el("div", { class: "clr-routes-chain" }, el("span", {}, "Do it yourself: " + D.chain.length + " stages, one result"), el("div", {}, D.chain.map(function (r, i) {
          var n = count(r), all = steps(r).length;
          return button(r, [i + 1 + ". " + D.routes[r].title + " ", el("em", {}, n === all ? "done" : n + " of " + all), el("i", { style: "width:" + n / all * 100 + "%" })]);
        }))),
        el("div", {}, el("span", {}, "Later, when it runs"), el("div", {}, D.later.map(function (r) { return button(r); }))));
    }

    function drawMap() {
      var mine = {}, s = part || ended ? null : step(), any = D.routes[route].any;
      if (!part && !ended) steps().forEach(function (x, i) { (mine[x.part] = mine[x.part] || []).push(i); });
      var svg = el("svg", { viewBox: "0 0 " + D.size.join(" "), role: "group", "aria-label": "Map of the installation: each part opens", class: s ? "clr-routing" : null },
        D.zones.map(function (z) {
          return [el("rect", { class: "clr-zone", x: z.box[0], y: z.box[1], width: z.box[2], height: z.box[3], rx: 12 }), el("text", { class: "clr-zone-name", x: z.box[0] + 12, y: z.box[1] + 20 }, z.label)];
        }),
        D.lines.map(function (l) { return el("path", { class: "clr-line" + (l.writes ? " clr-writes" : ""), d: l.d }); }));
      Object.keys(D.parts).forEach(function (k) {
        var p = D.parts[k], b = p.box, on = part ? part === k : s && s.part === k, here = mine[k] || [], cls = "clr-node clr-" + p.kind;
        if ((ended && complete() && !p.optional) || (here.length && here.every(function (i) { return saved.done[steps()[i].id]; }))) cls += " clr-done";
        else if (here.length || (s && (s.also || []).indexOf(k) >= 0)) cls += " clr-todo";
        if (on) cls += " clr-on";
        var open = function () { pick(k); };
        svg.appendChild(el("g", { class: cls, "data-part": k, tabindex: "0", role: "button", "aria-pressed": String(!!on), onclick: open,
          "aria-label": p.name + ": " + p.short + "." + (here.length && !any ? " Step " + here.map(function (i) { return i + 1; }).join(" and ") + "." : ""),
          onkeydown: function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } } },
          el("rect", { x: b[0], y: b[1], width: b[2], height: b[3], rx: 8 }),
          el("text", { x: b[0] + 14, y: b[1] + b[3] / 2 - 3 }, p.name),
          el("text", { class: "clr-short", x: b[0] + 14, y: b[1] + b[3] / 2 + 17 }, p.short),
          here.map(function (i, j) {
            var x = b[0] + b[2] - 12 - (here.length - 1 - j) * 27;
            return el("g", { class: "clr-badge" }, el("circle", { cx: x, cy: b[1], r: 12 }), el("text", { x: x, y: b[1] + 4.5 }, any ? "?" : saved.done[steps()[i].id] ? "\u2713" : i + 1));
          })));
      });
      put(map, svg);
    }
    /* A part of the route opens its step, and its next one when it is chosen again; any other part says what it is. */
    function pick(k) {
      var here = [];
      if (!part && !ended) steps().forEach(function (s, i) { if (s.part === k) here.push(i); });
      tip.style.opacity = 0;
      if (here.length && !(here.length === 1 && here[0] === at)) {
        var i = here.indexOf(at);
        at = i < 0 ? here[0] : here[(i + 1) % here.length];
        moved();
      } else { part = k; ended = false; }
      draw();
      map.querySelector('[data-part="' + k + '"]').focus({ preventScroll: true });
    }

    /* A long stage is in groups: a step with `group` starts one. Each opens at its first step that is not done. */
    function groups() {
      var out = [];
      steps().forEach(function (s, i) {
        if (s.group) out.push({ title: s.group, from: i, all: 0, done: 0, next: -1 });
        var g = out[out.length - 1];
        if (!g) return;
        g.all++;
        if (saved.done[s.id]) g.done++;
        else if (g.next < 0) g.next = i;
      });
      return out;
    }
    function groupView() {
      var all = groups();
      if (!all.length) return null;
      return el("div", { class: "clr-groups", role: "group", "aria-label": "The parts of this stage" }, all.map(function (g) {
        var here = at >= g.from && at < g.from + g.all;
        return el("button", { type: "button", "aria-pressed": String(here), onclick: function () { at = g.next < 0 ? g.from : g.next; moved(); draw(); heading(); } },
          g.title + " ", el("em", {}, g.done === g.all ? "done" : g.done + " of " + g.all));
      }));
    }

    function fields(names) {
      return el("div", { class: "clr-fields" }, names.map(function (k) {
        var f = D.fields[k], id = "clr-f-" + k, label = el("span", {});
        live.push(function () {
          var from = firstUse[k], again = from && from !== route && D.chain.indexOf(route) > D.chain.indexOf(from) && given(k);
          put(label, plain(f.label), again ? el("em", {}, " from stage " + (D.chain.indexOf(from) + 1)) : null);
        });
        return el("label", { for: id }, label, el("input", { id: id, value: saved.answers[k] || "", placeholder: f.example, autocomplete: "off", spellcheck: "false",
          inputmode: f.number ? "numeric" : null, oninput: function (e) { saved.answers[k] = e.target.value; save(); update(); } }));
      }));
    }
    function liveBox(make) { var n = el("div", { class: "clr-live" }); live.push(function () { put(n, make()); }); return n; }
    function liveCode(make, label, cls) { var n = el("span", {}); live.push(function () { put(n, make()); }); return code(n, label, cls); }
    function deeper(link) { return el("p", { class: "clr-deep" }, "Go deeper: ", el("a", { href: link[0] }, link[1])); }

    function drawStep() {
      var r = D.routes[route], s = step(), chain = D.chain.indexOf(route), last = at === steps().length - 1, f = stepFile(s), mine = null;
      if (f) mine = f.parts.filter(function (p) { return s.puts.indexOf(p.id) >= 0; });
      var onward = !last ? "Next" : chain < 0 ? "Start again" : chain < D.chain.length - 1 ? "Continue: " + D.routes[D.chain[chain + 1]].title : "Finish";
      put(panel,
        el("p", { class: "clr-where" }, (chain >= 0 ? "Stage " + (chain + 1) + ", " : "") + r.title + (steps().length > 1 && !r.any ? ", step " + (at + 1) + " of " + steps().length : "") + ": " + D.parts[s.part].name),
        r.any ? el("div", { class: "clr-nav", role: "group", "aria-label": "What do you see?" }, steps().map(function (x, i) {
          return el("button", { type: "button", "aria-pressed": String(i === at), onclick: function () { at = i; moved(); draw(); heading(); } }, x.title);
        })) : null,
        groupView(),
        el("h2", { tabindex: "-1" }, s.title),
        el("p", {}, s.text),
        at === 0 && r.gives ? el("p", { class: "clr-feeds" }, r.gives) : null,
        s.fields ? fields(s.fields) : null,
        s.disk ? liveBox(diskView) : null,
        s.list ? el("ul", {}, s.list.map(function (x) { return el("li", {}, el("strong", {}, x[0]), ": " + x[1]); })) : null,
        (s.code || []).map(function (c) { return liveCode(function () { return marked(c.text.replace(/\n$/, "")); }, c.lang === "yaml" ? "Lines to change" : "Command"); }),
        s.prompt ? liveCode(function () { return promptView(s); }, "The prompt", "clr-wrap") : null,
        s.optional ? el("label", { class: "clr-check" }, el("input", { type: "checkbox", checked: left(s), onchange: function (e) { saved.left[s.id] = e.target.checked; save(); update(); } }), s.optional + ": leave this out") : null,
        mine ? liveBox(function () {
          return left(s) ? el("p", {}, "These lines are not in your file.") : [el("p", { class: "clr-where" }, "This goes into " + f.name + ":"),
            code(lines(mine).map(function (l, i) { return [i ? "\n" : "", marked(l.text)]; }), "Lines for " + f.name, "clr-part")];
        }) : null,
        s.see ? el("p", { class: "clr-see" }, el("strong", {}, "You should see: "), el("code", {}, s.see)) : null,
        s.expect ? el("p", { class: "clr-see" }, el("strong", {}, "You should see: "), s.expect) : null,
        s.care ? el("p", { class: "clr-care" }, s.care) : null,
        last && r.have ? el("p", { class: "clr-feeds" }, "After this step: " + r.have) : null,
        deeper(s.link || D.parts[s.part].link),
        !r.any && steps().length > 1 ? el("div", { class: "clr-nav" },
          el("button", { type: "button", disabled: at === 0, onclick: function () { at--; moved(); draw(); heading(); } }, "Back"),
          el("button", { type: "button", class: "clr-go", onclick: onwards }, onward)) : null);
    }
    function onwards() {
      var chain = D.chain.indexOf(route);
      if (chain >= 0) { saved.done[step().id] = true; save(); }
      if (at < steps().length - 1) { at++; moved(); }
      else if (chain < 0) { at = 0; moved(); }
      else if (chain < D.chain.length - 1) go(D.chain[chain + 1], 0);
      else ended = true;
      draw(); heading();
    }
    function drawPart() {
      var p = D.parts[part];
      put(panel, el("p", { class: "clr-where" }, "A part of the installation"), el("h2", { tabindex: "-1" }, p.name), el("p", {}, p.is), deeper(p.link),
        el("div", { class: "clr-nav" }, el("button", { type: "button", onclick: function () { part = null; draw(); heading(); } }, "Back to: " + D.routes[route].title)));
    }
    function forget() {
      saved.answers = {}; saved.done = {}; saved.left = {}; save();
      go(D.chain[0], 0); draw(); heading();
    }
    function drawEnd() {
      var f = D.finish, all = complete(), examples = D.files.map(function (x) { return unanswered(x) ? x.name : null; }).filter(Boolean);
      put(panel, el("p", { class: "clr-where" }, "The end of stage " + D.chain.length), el("h2", { tabindex: "-1" }, all ? f.title : "Not finished yet"),
        el("p", {}, all ? f.text : f.missing),
        all ? el("p", { class: "clr-see" }, el("strong", {}, "Try it: "), f["try"]) : null,
        all ? el("p", {}, "From now on you need only the routes under Later.") : null,
        examples.length ? el("p", { class: "clr-care" }, "There are still example values in " + examples.join(" and in ") + ". They are underlined.") : null,
        deeper(f.link),
        el("div", { class: "clr-nav" }, D.chain.filter(function (r) { return count(r) < steps(r).length; }).map(function (r) {
          return el("button", { type: "button", onclick: function () { go(r); draw(); heading(); } }, "Go to: " + D.routes[r].title);
        })));
    }

    /* The answers that are still the example, in the lines that the file has now. */
    function unanswered(f) {
      var open = {};
      fileParts(f).forEach(function (p) { (p.text.match(TOKEN) || []).forEach(function (m) { var k = m.slice(2, -2); if (!given(k)) open[k] = true; }); });
      return Object.keys(open).length;
    }
    function drawFiles() {
      var all = [];
      D.files.forEach(function (f) { all = all.concat(fileParts(f)); });
      var n = all.filter(function (p) { return saved.done[owner[p.id].id]; }).length, f = D.files[tab], examples = unanswered(f);
      put(sofar, n + " of " + all.length + " pieces are done. " + (n < all.length ? "The pale lines come from steps that you have not reached yet. " : "") +
        (examples ? "This file still has " + examples + (examples === 1 ? " example value" : " example values") + ", underlined: put your own in its place." : "It has no example value left."));
      put(tabs, D.files.map(function (x, i) { return el("button", { type: "button", "aria-pressed": String(i === tab), onclick: function () { tab = i; drawFiles(); tabs.children[i].focus(); } }, x.name); }));
      put(file, code(fileView(f), f.name));
      var pre = file.querySelector("pre"), now = pre.querySelector(".clr-now");
      if (now) pre.scrollTop = now.offsetTop - 40;
    }

    function update() { live.forEach(function (f) { f(); }); drawFiles(); }
    function draw() {
      live = [];
      drawRoutes(); drawMap();
      if (ended) drawEnd(); else if (part) drawPart(); else drawStep();
      update();
      /* On a small screen the map is wider than its box: bring the part in hand into view. */
      var on = map.querySelector(".clr-on");
      if (on && map.scrollWidth > map.clientWidth) {
        var a = on.getBoundingClientRect(), z = map.getBoundingClientRect();
        map.scrollLeft += a.left + a.width / 2 - z.left - z.width / 2;
      }
    }

    map.addEventListener("pointermove", function (e) {
      var n = e.target.closest && e.target.closest(".clr-node");
      if (!n || e.pointerType === "touch") { tip.style.opacity = 0; return; }
      tip.textContent = D.parts[n.getAttribute("data-part")].is.split(". ")[0].replace(/\.$/, "") + ".";
      tip.style.opacity = 1;
      tip.style.left = Math.max(8, Math.min(e.clientX + 16, innerWidth - 280)) + "px";
      tip.style.top = e.clientY + 18 + "px";
    });
    map.addEventListener("pointerleave", function () { tip.style.opacity = 0; });

    /* #<route> or #<route>/<step> opens it, also from another page. */
    function fromAddress() {
      var h = location.hash.slice(1).split("/");
      if (!D.routes[h[0]]) return false;
      var i = steps(h[0]).findIndex(function (s) { return s.id === h[1]; });
      go(h[0], i >= 0 ? i : undefined);
      return true;
    }
    window.addEventListener("hashchange", function () { if (box.isConnected && fromAddress()) draw(); });

    put(box, bar, el("div", { class: "clr-desk" }, map, panel,
      el("section", { class: "clr-sofar", "aria-label": "Your files so far" }, el("h2", {}, "Your files so far"), sofar, tabs, file,
        el("p", { class: "clr-where" }, "What you type stays in this browser. ", el("button", { type: "button", class: "clr-plain", onclick: forget }, "Forget my answers and start over")))), tip);
    if (!fromAddress()) { var open = D.chain.find(function (r) { return count(r) < steps(r).length; }); route = open || D.chain[0]; at = Math.max(0, steps().findIndex(function (s) { return !saved.done[s.id]; })); }
    draw();
    box.setAttribute("data-clr-on", "");
  }

  function init() {
    Array.prototype.forEach.call(document.querySelectorAll(".clr-chart"), function (box) {
      var data = document.querySelector("script.clr-chart-data"), end = document.querySelector(".clr-chart-end");
      if (!data || !end || box.hasAttribute("data-clr-on")) return;
      build(box, JSON.parse(data.textContent));
      var list = document.createElement("details");
      list.className = "clr-chart-list";
      list.appendChild(document.createElement("summary")).textContent = "Every step as a list";
      while (box.nextSibling && box.nextSibling !== end) list.appendChild(box.nextSibling);
      box.parentNode.insertBefore(list, end);
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
  /* Material's instant navigation swaps the page without a reload. */
  if (window.document$ && window.document$.subscribe) window.document$.subscribe(init);
})();
