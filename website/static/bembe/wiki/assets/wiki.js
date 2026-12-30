/* Progressive enhancement for T-W020's inert prompt disclosures; no framework. */
(() => {
  "use strict";
  function init() {
    const root = document.querySelector(".wiki-content") || document.querySelector("main");
    if (!root) return;
    const slug = (
      document.body.dataset.wikiPage ||
      location.pathname.replace(/\/$/, "").split("/").pop() ||
      "index"
    ).replace(/[^a-z0-9-]/gi, "-");
    let ordinal = 0;
    function headingBefore(node) {
      let label = "this entry";
      for (const heading of root.querySelectorAll("h1,h2,h3,h4")) {
        if (heading.compareDocumentPosition(node) & Node.DOCUMENT_POSITION_FOLLOWING)
          label = heading.textContent.trim();
      }
      return label;
    }
    // Fallback for preserved live comments. The renderer should emit disclosures
    // itself, keeping prompts available without JavaScript. Fences are inert text.
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_COMMENT);
    const comments = [];
    while (walker.nextNode()) {
      const comment = walker.currentNode;
      if (
        !comment.parentElement?.closest("pre,code,script,style,template,[data-wiki-prompt]") &&
        /^\s*prompt:/.test(comment.data)
      )
        comments.push(comment);
    }
    for (const comment of comments) {
      const text = comment.data.replace(/^\s*prompt:/, "").trim();
      if (!text) continue;
      const host = document.createElement("div");
      host.className = "wiki-prompt";
      host.dataset.wikiPrompt = "";
      host.dataset.promptLabel = headingBefore(comment);
      const details = document.createElement("details");
      const summary = document.createElement("summary");
      summary.textContent = `Contribution prompt — ${host.dataset.promptLabel}`;
      const pre = document.createElement("pre");
      pre.dataset.promptText = "";
      pre.textContent = text;
      details.append(summary, pre);
      host.append(details);
      comment.replaceWith(host);
    }
    for (const host of root.querySelectorAll("[data-wiki-prompt]")) {
      ordinal++;
      if (host.dataset.promptReady === "true") continue;
      const source = host.querySelector("[data-prompt-text]");
      if (!source || !source.textContent.trim()) continue;
      host.dataset.promptReady = "true";
      host.classList.add("wiki-prompt");
      const label = host.dataset.promptLabel || headingBefore(host);
      const text = source.textContent.trim();
      if (!source.id) {
        let id = `${slug}-prompt-${ordinal}`;
        while (document.getElementById(id)) id += "-text";
        source.id = id;
      }
      source.tabIndex = 0;
      source.setAttribute("aria-label", `Prompt text for ${label}`);
      const button = host.querySelector("button.wiki-copy") || document.createElement("button");
      button.type = "button";
      button.className = "wiki-copy";
      button.textContent = "Copy prompt";
      button.setAttribute("aria-label", `Copy prompt for ${label}`);
      button.setAttribute("aria-controls", source.id);
      const status = document.createElement("span");
      status.className = "wiki-copy-status";
      status.setAttribute("role", "status");
      status.setAttribute("aria-live", "polite");
      status.setAttribute("aria-atomic", "true");
      host.prepend(button);
      host.append(status);
      let reset;
      button.addEventListener("click", async () => {
        clearTimeout(reset);
        const wasFocused = document.activeElement === button;
        let copied = false;
        button.disabled = true;
        status.textContent = "";
        try {
          if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable");
          await navigator.clipboard.writeText(text);
          copied = true;
          button.textContent = "copied";
          button.setAttribute("aria-label", `copied — prompt for ${label}`);
          status.textContent = "Prompt copied.";
          reset = setTimeout(() => {
            button.textContent = "Copy prompt";
            button.setAttribute("aria-label", `Copy prompt for ${label}`);
          }, 2400);
        } catch {
          button.textContent = "Copy prompt";
          button.setAttribute("aria-label", `Copy prompt for ${label}`);
          const details = source.closest("details");
          if (details) details.open = true;
          source.focus();
          const selection = window.getSelection();
          const range = document.createRange();
          range.selectNodeContents(source);
          selection?.removeAllRanges();
          selection?.addRange(range);
          status.textContent =
            "Clipboard unavailable. Prompt text selected; use your device’s Copy command.";
        } finally {
          button.disabled = false;
          // Some browsers blur disabled buttons; restore keyboard focus only if
          // it fell back to the body, never steal it from another control.
          if (copied && wasFocused && document.activeElement === document.body) button.focus();
        }
      });
    }
  }
  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();
})();
