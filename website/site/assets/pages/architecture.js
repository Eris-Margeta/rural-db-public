// Architecture page: write-path walkthrough (autoplay in view, pause/resume, manual steps).
(() => {
  const root = document.querySelector("[data-story]");
  if (!root) return;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  const steps = [...root.querySelectorAll(".story-steps li")];
  const nodes = [...root.querySelectorAll(".node")];
  const svg = root.querySelector("#story-svg");
  const prog = root.querySelector("#story-prog");
  const count = root.querySelector(".story-count");
  const toggle = root.querySelector('[data-act="toggle"]');
  const N = steps.length;
  let cur = 0,
    timer = null,
    inView = false,
    userPaused = false;

  const render = () => {
    steps.forEach((li, i) => {
      li.classList.toggle("on", i === cur);
      li.classList.toggle("done", i < cur);
    });
    nodes.forEach((n, i) => {
      n.classList.toggle("on", i === cur);
      n.classList.toggle("done", i < cur);
    });
    svg.setAttribute("class", "s" + cur);
    prog.setAttribute("d", "M75 100 H" + (75 + cur * 150));
    count.textContent = "Step " + (cur + 1) + " of " + N;
    steps.forEach((li, i) =>
      li.querySelector("button").setAttribute("aria-current", i === cur ? "step" : "false"),
    );
  };
  const go = (i) => {
    cur = (i + N) % N;
    render();
  };
  const stop = () => {
    clearInterval(timer);
    timer = null;
  };
  const play = () => {
    if (timer || reduce.matches || userPaused || !inView || document.hidden) return;
    timer = setInterval(() => go(cur + 1), 3200);
  };
  const sync = () => {
    const running = !reduce.matches && !userPaused;
    toggle.hidden = reduce.matches;
    toggle.textContent = running ? "Pause" : "Play";
    toggle.setAttribute("aria-pressed", String(running));
    stop();
    play();
  };

  steps.forEach((li, i) =>
    li.querySelector("button").addEventListener("click", () => {
      userPaused = true;
      go(i);
      sync();
    }),
  );
  root.querySelector('[data-act="prev"]').addEventListener("click", () => {
    userPaused = true;
    go(cur - 1);
    sync();
  });
  root.querySelector('[data-act="next"]').addEventListener("click", () => {
    userPaused = true;
    go(cur + 1);
    sync();
  });
  toggle.addEventListener("click", () => {
    userPaused = !userPaused;
    sync();
  });

  if ("IntersectionObserver" in window) {
    new IntersectionObserver(
      (es) => {
        inView = es[0].isIntersecting;
        inView ? play() : stop();
      },
      { threshold: 0.35 },
    ).observe(root);
  } else inView = false;
  document.addEventListener("visibilitychange", () => (document.hidden ? stop() : play()));
  reduce.addEventListener("change", sync);
  render();
  sync();
})();
