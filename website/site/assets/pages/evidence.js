// Evidence page: counterexample trace toggle (progressive enhancement; both traces are in the HTML).
(() => {
  const root = document.querySelector("[data-trace]");
  if (!root) return;
  const btns = root.querySelectorAll("[data-show]");
  const boxes = root.querySelectorAll("[data-box]");
  btns.forEach((b) =>
    b.addEventListener("click", () => {
      btns.forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      boxes.forEach((bx) => {
        bx.hidden = bx.dataset.box !== b.dataset.show;
      });
    }),
  );
  root.querySelectorAll("[data-js-only]").forEach((e) => (e.hidden = false));
  boxes.forEach((bx) => {
    bx.hidden = bx.dataset.box !== "ok";
  });
})();
