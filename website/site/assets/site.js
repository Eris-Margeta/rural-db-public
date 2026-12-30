// RURAL shared shell behaviour: nav state, mobile menu, reveals, motion lifecycle, copy buttons.
(() => {
  const doc = document;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");

  // Shared docs TOC / platform section spy (one observer for all headings).
  const sectionLinks = [...doc.querySelectorAll('.toc a[href^="#"], .shape-nav a[href^="#"]')];
  const sections = sectionLinks
    .map((link) => {
      const target = doc.getElementById(decodeURIComponent(link.hash.slice(1)));
      return (
        target && {
          link,
          heading: target.matches("h1,h2,h3,h4,h5,h6")
            ? target
            : target.querySelector("h1,h2,h3,h4,h5,h6") || target,
        }
      );
    })
    .filter(Boolean)
    .sort((a, b) =>
      a.heading.compareDocumentPosition(b.heading) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1,
    );
  const revealLink = (link) => {
    // Scroll the containing sidebar only; scrollIntoView can also move the page.
    for (let box = link.parentElement; box && box !== doc.body; box = box.parentElement) {
      const css = getComputedStyle(box);
      if (!/(auto|scroll)/.test(css.overflowY + css.overflowX)) continue;
      const rect = link.getBoundingClientRect(),
        bounds = box.getBoundingClientRect();
      if (rect.top < bounds.top) box.scrollTop += rect.top - bounds.top;
      else if (rect.bottom > bounds.bottom) box.scrollTop += rect.bottom - bounds.bottom;
      if (rect.left < bounds.left) box.scrollLeft += rect.left - bounds.left;
      else if (rect.right > bounds.right) box.scrollLeft += rect.right - bounds.right;
      break;
    }
  };
  let currentSection;
  const updateSection = () => {
    if (!sections.length) return;
    let current = sections[0];
    for (const entry of sections) {
      if (entry.heading.getBoundingClientRect().top <= innerHeight * 0.3) current = entry;
      else break;
    }
    if (current === currentSection) return;
    currentSection = current;
    sectionLinks.forEach((link) => {
      const active = link === current.link;
      if (active) link.setAttribute("aria-current", "true");
      else link.removeAttribute("aria-current");
      link.classList.toggle("on", active);
    });
    revealLink(current.link);
  };
  if (sections.length) {
    if ("IntersectionObserver" in window) {
      const spy = new IntersectionObserver(updateSection, { rootMargin: "0px 0px -70% 0px" });
      sections.forEach((entry) => spy.observe(entry.heading));
    }
    // Also handle jumps past the observer band and long gaps between headings.
    let queued = false;
    addEventListener(
      "scroll",
      () => {
        if (queued) return;
        queued = true;
        requestAnimationFrame(() => {
          queued = false;
          updateSection();
        });
      },
      { passive: true },
    );
    addEventListener("hashchange", () => requestAnimationFrame(updateSection));
    addEventListener("resize", updateSection);
    addEventListener("load", updateSection);
    updateSection();
  }
  doc.querySelectorAll('.docs-side a[aria-current="page"]').forEach(revealLink);

  // Offer a reload once per page lifetime. No persistence or automatic reload.
  const pageBuild = doc.querySelector('meta[name="rural-build"]')?.content;
  if (pageBuild) {
    let offered = false,
      checking = false;
    const checkBuild = async () => {
      if (doc.hidden || offered || checking) return;
      checking = true;
      try {
        const response = await fetch("/build.json", { cache: "no-store", credentials: "omit" });
        if (!response.ok) return;
        const build = await response.json();
        if (
          typeof build.build_id !== "string" ||
          !build.build_id ||
          build.build_id === pageBuild ||
          offered
        )
          return;
        offered = true;
        const notice = doc.createElement("div");
        notice.className = "build-notice";
        notice.setAttribute("role", "status");
        notice.setAttribute("aria-live", "polite");
        const message = doc.createElement("p");
        message.textContent = "New version available. This page was updated since you opened it.";
        const reload = doc.createElement("button");
        reload.type = "button";
        reload.className = "btn btn-primary";
        reload.textContent = "Reload";
        reload.addEventListener("click", () => location.reload());
        const dismiss = doc.createElement("button");
        dismiss.type = "button";
        dismiss.className = "btn btn-ghost";
        dismiss.textContent = "Dismiss";
        dismiss.addEventListener("click", () => notice.remove());
        notice.append(message, reload, dismiss);
        doc.body.appendChild(notice);
      } catch {
        /* Deployment checks are optional and fail silently. */
      } finally {
        checking = false;
      }
    };
    const onIdle = () => {
      if ("requestIdleCallback" in window) requestIdleCallback(checkBuild, { timeout: 5000 });
      else setTimeout(checkBuild, 0);
    };
    if (doc.readyState === "complete") onIdle();
    else addEventListener("load", onIdle, { once: true });
    doc.addEventListener("visibilitychange", () => {
      if (!doc.hidden) checkBuild();
    });
    setInterval(checkBuild, 10 * 60 * 1000);
  }

  // nav border on scroll
  const nav = doc.getElementById("nav");
  const onScroll = () => nav && nav.classList.toggle("scrolled", scrollY > 8);
  addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  // mobile menu
  const btn = doc.querySelector(".menu-btn");
  const menu = doc.getElementById("mobile-menu");
  if (btn && menu) {
    const setOpen = (open, restore) => {
      btn.setAttribute("aria-expanded", String(open));
      btn.setAttribute("aria-label", open ? "Close menu" : "Open menu");
      menu.classList.toggle("open", open);
      doc.body.style.overflow = open ? "hidden" : "";
      const main = doc.getElementById("main");
      if (main) main.inert = open;
      if (open) {
        const first = menu.querySelector("a");
        first && first.focus({ preventScroll: true });
      } else if (restore) btn.focus({ preventScroll: true });
    };
    btn.addEventListener("click", () =>
      setOpen(btn.getAttribute("aria-expanded") !== "true", false),
    );
    doc.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && menu.classList.contains("open")) setOpen(false, true);
    });
    menu.addEventListener("click", (e) => {
      if (e.target.closest("a")) setOpen(false, false);
    });
    matchMedia("(min-width: 1081px)").addEventListener("change", (e) => {
      if (e.matches) setOpen(false, false);
    });
  }

  // reveals (content is visible without JS; .js class enables the effect)
  const els = doc.querySelectorAll(".reveal");
  const showAll = () => els.forEach((e) => e.classList.add("in"));
  if (reduce.matches || !("IntersectionObserver" in window)) showAll();
  else {
    const io = new IntersectionObserver(
      (es) =>
        es.forEach((e) => {
          if (e.isIntersecting) {
            e.target.classList.add("in");
            io.unobserve(e.target);
          }
        }),
      { rootMargin: "0px 0px -6% 0px" },
    );
    els.forEach((e) => io.observe(e));
    setTimeout(showAll, 4000); // never leave content hidden
  }

  // pause decorative SVG motion offscreen and in hidden tabs
  const animated = doc.querySelectorAll("svg[data-motion]");
  const vis = new Map();
  const apply = (s) => {
    const run = vis.get(s) && !doc.hidden && !reduce.matches;
    s.classList.toggle("paused", !run);
    if (s.pauseAnimations) run ? s.unpauseAnimations() : s.pauseAnimations();
  };
  if ("IntersectionObserver" in window) {
    const mo = new IntersectionObserver((es) =>
      es.forEach((e) => {
        vis.set(e.target, e.isIntersecting);
        apply(e.target);
      }),
    );
    animated.forEach((s) => mo.observe(s));
  }
  doc.addEventListener("visibilitychange", () => animated.forEach(apply));
  reduce.addEventListener("change", () => animated.forEach(apply));

  // heading anchors + copy buttons for code
  doc.querySelectorAll("pre").forEach((pre) => {
    if (!navigator.clipboard) return;
    const b = doc.createElement("button");
    b.type = "button";
    b.className = "copy-btn";
    b.textContent = "Copy";
    b.addEventListener("click", async () => {
      try {
        // The visible button label changes after each click and is part of the pre.
        const content = pre.cloneNode(true);
        content.querySelector(".copy-btn")?.remove();
        await navigator.clipboard.writeText(content.textContent.trimEnd());
        b.textContent = "Copied";
      } catch {
        b.textContent = "Copy failed";
      }
      setTimeout(() => (b.textContent = "Copy"), 1800);
    });
    pre.style.position = "relative";
    pre.appendChild(b);
  });
})();
