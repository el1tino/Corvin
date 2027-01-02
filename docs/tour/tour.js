// One step at a time. The address says which (#times), so links, the
// browser's Back and a reload work by themselves. Without this file the
// steps stand one below the other.
"use strict";

const steps = [...document.querySelectorAll(".step")];
const parts = [...document.querySelectorAll(".rail a")];

function current() {
  return steps.find((step) => `#${step.id}` === location.hash) ?? steps[0];
}

function show() {
  const step = current();
  steps.forEach((other) => { other.hidden = other !== step; });
  const now = parts.findIndex((part) => part.dataset.steps.split(" ").includes(step.id));
  parts.forEach((part, i) => {
    part.dataset.state = now === -1 || i < now ? "done" : i === now ? "now" : "ahead";
    if (i === now) part.setAttribute("aria-current", "step");
    else part.removeAttribute("aria-current");
  });
  // The next picture, so that it is there when it is wanted.
  steps[steps.indexOf(step) + 1]?.querySelector("img")?.setAttribute("loading", "eager");
}

// The top of the page, where the words start, and not the step's own top.
history.scrollRestoration = "manual";
addEventListener("load", () => scrollTo(0, 0));

addEventListener("hashchange", () => {
  show();
  scrollTo(0, 0);
  current().querySelector("h2").focus({ preventScroll: true });
});

addEventListener("keydown", (event) => {
  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  const way = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
  const next = way && steps[steps.indexOf(current()) + way];
  if (next) location.hash = next.id;
});

document.documentElement.classList.add("one-at-a-time");
show();
