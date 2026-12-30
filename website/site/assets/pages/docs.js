(function () {
  var q = document.getElementById("docs-q");
  if (q) {
    var cards = [].slice.call(document.querySelectorAll("[data-doc]"));
    var groups = [].slice.call(document.querySelectorAll("[data-group]"));
    var empty = document.getElementById("docs-empty");
    var live = document.getElementById("docs-live");
    var total = cards.length;
    var apply = function () {
      var terms = q.value.toLowerCase().split(/\s+/).filter(Boolean);
      var shown = 0;
      cards.forEach(function (c) {
        var h = c.getAttribute("data-hay");
        var ok = terms.every(function (t) {
          return h.indexOf(t) > -1;
        });
        c.hidden = !ok;
        if (ok) shown++;
      });
      groups.forEach(function (g) {
        g.hidden = !g.querySelector("[data-doc]:not([hidden])");
      });
      empty.hidden = shown > 0;
      live.textContent = terms.length
        ? shown + " of " + total + " documents"
        : total + " documents";
    };
    q.addEventListener("input", apply);
    if (q.form)
      q.form.addEventListener("submit", function (e) {
        e.preventDefault();
      });
    var clr = document.getElementById("docs-clear");
    if (clr)
      clr.addEventListener("click", function () {
        q.value = "";
        apply();
        q.focus();
      });
    var p = new URLSearchParams(location.search).get("q");
    if (p) {
      q.value = p;
      apply();
    }
  }
})();
