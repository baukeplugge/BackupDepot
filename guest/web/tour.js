"use strict";
// First-use tour for the web interface and the management page. A floating card explains one page at a
// time and marks its menu entry; the page stays usable. "Seen" is remembered per browser.
const tour = (() => {
  const seen = new Set();   // fallback when localStorage is blocked, for example in an iframe
  let box = null;
  let marked = null;
  let key = "";
  let before = "";

  const done = (name) => {
    try { return seen.has(name) || localStorage.getItem(name) !== null; } catch { return seen.has(name); }
  };
  const remember = (name) => {
    seen.add(name);
    try { localStorage.setItem(name, "done"); } catch { /* not available */ }
  };
  const mark = (node) => {
    marked?.classList.remove("tour-mark");
    marked = node;
    marked?.classList.add("tour-mark");
  };
  // Removes the card without remembering anything (logged out).
  const stop = () => {
    mark(null);
    box?.remove();
    box = null;
  };
  // Skip and Finish: do not show again, and return to the page the tour started on.
  const close = () => {
    remember(key);
    stop();
    location.hash = before;
  };

  // steps: [{title, text, page, target}]
  const start = (name, steps) => {
    stop();
    key = name;
    before = location.hash;
    let index = 0;
    const make = (tag, text) => Object.assign(document.createElement(tag), { textContent: text || "" });
    const button = (text, action, className) => Object.assign(make("button", text), { type: "button", onclick: action, className: className || "" });
    box = make("div");
    box.className = "tour";
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-label", "First use tour");
    box.onkeydown = (event) => { if (event.key === "Escape") close(); };
    const count = make("small");
    const title = make("h2");
    const text = make("p");
    text.setAttribute("aria-live", "polite");
    const skip = button("Skip tour", close, "tour-skip");
    const back = button("Back", () => show(index - 1), "secondary");
    const next = button("Next", () => (index === steps.length - 1 ? close() : show(index + 1)), "primary");
    const row = make("div");
    row.className = "tour-buttons";
    row.append(skip, back, next);
    box.append(count, title, text, row);
    document.body.append(box);

    function show(at) {
      index = at;
      const step = steps[at];
      if (step.page) location.hash = step.page;
      count.textContent = `Step ${at + 1} of ${steps.length}`;
      title.textContent = step.title;
      text.textContent = step.text;
      back.hidden = at === 0;
      skip.hidden = at === steps.length - 1;
      next.textContent = at === steps.length - 1 ? "Finish" : "Next";
      mark(step.target ? document.querySelector(step.target) : null);
    }
    show(0);
    next.focus();
  };

  return {
    start,
    stop,
    // Starts the tour only when this browser has not finished or skipped it.
    first: (name, steps) => { if (!box && !done(name)) start(name, steps); },
  };
})();
