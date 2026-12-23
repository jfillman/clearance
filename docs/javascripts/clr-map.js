/* The "you are here" map (DOC-13, overrides/partials/clr-map.html): on hover or keyboard focus of a part, the caption
   previews where its link goes; it returns to this page's part when the pointer or focus leaves. Everything else
   (the links, the highlight, the phone strip) works without this script. Plain JavaScript, no library. */
(function () {
  function wire(root) {
    var text = root.querySelector(".clr-map__caption-text");
    var label = root.querySelector(".clr-map__here-label");
    if (!text || !label) return;
    var defText = text.getAttribute("data-default");
    var defLabel = label.textContent;
    function show(part) {
      label.textContent = part.classList.contains("clr-map__part--here") ? defLabel : "Go to:";
      text.textContent = part.getAttribute("data-label") + " \u2014 " + part.getAttribute("data-summary");
    }
    function reset() {
      label.textContent = defLabel;
      text.textContent = defText;
    }
    root.querySelectorAll(".clr-map__part").forEach(function (part) {
      part.addEventListener("mouseenter", function () { show(part); });
      part.addEventListener("focus", function () { show(part); });
      part.addEventListener("mouseleave", reset);
      part.addEventListener("blur", reset);
    });
  }
  function init() {
    document.querySelectorAll(".clr-map").forEach(function (root) {
      if (root.dataset.clrMapWired) return;
      root.dataset.clrMapWired = "1";
      wire(root);
    });
  }
  if (window.document$ && typeof window.document$.subscribe === "function") {
    window.document$.subscribe(init); /* Material's instant navigation swaps the page without a reload */
  } else if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
