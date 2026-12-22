/* The life of a change, interactive (DOC-6). Plain JavaScript, no framework, no network.
   The page holds the static diagram and, under it, a numbered list of the steps (tools/docs/life_of_a_change.py
   writes it). With JavaScript off the list is all there is. Here the list becomes a row of buttons, one per step,
   and a panel under them that shows the chosen step's summary, brief and a link to its reference.
   Keyboard: Tab reaches the row; Left and Right (Up and Down) move between steps, Home and End jump; the step
   chosen is read out because the panel is a polite live region. Enter or Space chooses a step. */
(function () {
  "use strict";
  function text(node, cls) {
    var el = node.querySelector("." + cls);
    return el ? el.textContent.trim() : "";
  }

  function build(box) {
    var list = box.querySelector("ol");
    if (!list || box.getAttribute("data-clr-life")) return;
    box.setAttribute("data-clr-life", "on");
    var steps = Array.prototype.map.call(list.children, function (li) {
      var link = li.querySelector(".clr-step-link a");
      return {
        name: text(li, "clr-step-name"),
        summary: text(li, "clr-step-summary"),
        brief: text(li, "clr-step-brief"),
        href: link ? link.getAttribute("href") : "",
        label: link ? link.textContent : ""
      };
    });
    var bar = document.createElement("div");
    bar.className = "clr-life-bar";
    bar.setAttribute("role", "group");
    bar.setAttribute("aria-label", "The steps of a change");
    var panel = document.createElement("div");
    panel.className = "clr-life-panel";
    panel.setAttribute("aria-live", "polite");
    panel.textContent = "Choose a step to see what happens in it.";
    var buttons = steps.map(function (s, i) {
      var b = document.createElement("button");
      b.type = "button";
      b.className = "clr-life-step";
      b.setAttribute("aria-pressed", "false");
      b.setAttribute("data-step", String(i + 1));
      b.textContent = (i + 1) + ". " + s.name;
      b.tabIndex = i === 0 ? 0 : -1;
      bar.appendChild(b);
      return b;
    });

    function choose(i, focus) {
      buttons.forEach(function (b, j) {
        b.setAttribute("aria-pressed", j === i ? "true" : "false");
        b.tabIndex = j === i ? 0 : -1;
      });
      var s = steps[i];
      panel.textContent = "";
      var h = document.createElement("p");
      h.className = "clr-life-name";
      h.textContent = (i + 1) + ". " + s.name + ": " + s.summary;
      var p = document.createElement("p");
      p.textContent = s.brief;
      panel.appendChild(h);
      panel.appendChild(p);
      if (s.href) {
        var a = document.createElement("a");
        a.href = s.href;
        a.textContent = s.label + " (the reference)";
        var q = document.createElement("p");
        q.appendChild(a);
        panel.appendChild(q);
      }
      if (focus) buttons[i].focus();
    }

    bar.addEventListener("click", function (e) {
      var i = buttons.indexOf(e.target);
      if (i >= 0) choose(i, false);
    });
    bar.addEventListener("keydown", function (e) {
      var i = buttons.indexOf(document.activeElement), n = buttons.length, to = -1;
      if (i < 0) return;
      if (e.key === "ArrowRight" || e.key === "ArrowDown") to = (i + 1) % n;
      else if (e.key === "ArrowLeft" || e.key === "ArrowUp") to = (i + n - 1) % n;
      else if (e.key === "Home") to = 0;
      else if (e.key === "End") to = n - 1;
      if (to < 0) return;
      e.preventDefault();
      buttons.forEach(function (b, j) { b.tabIndex = j === to ? 0 : -1; });
      buttons[to].focus();
    });

    box.classList.add("clr-life-js");
    list.parentNode.insertBefore(bar, list);
    list.parentNode.insertBefore(panel, list);
  }

  function init() {
    Array.prototype.forEach.call(document.querySelectorAll(".clr-life"), build);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
  /* Material's instant navigation swaps the page without a reload. */
  if (window.document$ && window.document$.subscribe) window.document$.subscribe(init);
})();
