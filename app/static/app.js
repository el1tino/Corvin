// Small helpers for the server-rendered pages. Everything works without
// them. They live in this file because the Content-Security-Policy
// (app/security_headers.py) refuses inline scripts.

// Ask before a form marked data-confirm="question" is sent.
document.addEventListener("submit", (event) => {
  const form = event.target;
  const question = form instanceof HTMLFormElement ? form.dataset.confirm : undefined;
  if (question && !window.confirm(question)) {
    event.preventDefault();
  }
});

// The result of the last action: can be dismissed, and is taken out of the
// address so that reloading the page doesn't say it again.
document.querySelectorAll("[data-flash]").forEach((flash) => {
  const close = document.createElement("button");
  close.type = "button";
  close.className = "flash-close";
  close.setAttribute("aria-label", "Dismiss this message");
  close.textContent = "\u00d7";
  close.addEventListener("click", () => flash.remove());
  flash.append(close);
  const url = new URL(window.location.href);
  url.searchParams.delete("msg");
  url.searchParams.delete("err");
  url.searchParams.delete("sig");
  window.history.replaceState(null, "", url);
});

// A link to a section inside a closed <details> opens it.
const openTarget = () => {
  const target = document.getElementById(decodeURIComponent(window.location.hash.slice(1)));
  for (let node = target; node; node = node.parentElement) {
    if (node instanceof HTMLDetailsElement) node.open = true;
  }
};
window.addEventListener("hashchange", openTarget);
openTarget();

// --- times on forms (app/api/form_times.py) ---------------------------------

const MINUTE = 60000;
const DAY = 1440 * MINUTE;

// What a clock on the wall in `zone` shows, as a datetime-local box writes it.
const wallClock = (instant, zone) => {
  const parts = {};
  new Intl.DateTimeFormat("en-GB", {
    timeZone: zone, hourCycle: "h23",
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit",
  }).formatToParts(instant).forEach(({ type, value }) => { parts[type] = value; });
  return `${parts.year.padStart(4, "0")}-${parts.month}-${parts.day}T${parts.hour}:${parts.minute}`;
};

// The instants at which that clock shows `text`: one, or two when the clocks
// went back over it, or none when they went forward.
const instantsOf = (text, zone) => {
  const asUtc = Date.parse(`${text}Z`);
  const found = [asUtc - DAY, asUtc + DAY].map((near) => {
    const offset = Date.parse(`${wallClock(near, zone)}Z`) - near;
    return asUtc - offset;
  }).filter((instant) => wallClock(instant, zone) === text);
  return [...new Set(found)].sort((a, b) => a - b);
};

document.querySelectorAll("form select[name=time_zone]").forEach((select) => {
  const local = select.dataset.other;
  const boxes = [...select.form.querySelectorAll("input[type=datetime-local]")];
  let zone = select.value;

  // The box as it was shown stands for the stored time, whichever of two it is.
  const instants = (box) => (
    box.dataset.utc && box.value === box.dataset.shown
      ? [Date.parse(`${box.dataset.utc}Z`)]
      : instantsOf(box.value, zone)
  );
  const echo = (box) => {
    const line = document.getElementById(`${box.id}-echo`);
    if (!line) return;
    if (!box.value) { line.textContent = ""; return; }
    const found = instants(box);
    const other = zone === "UTC" ? local : "UTC";
    if (found.length === 1) line.textContent = `= ${wallClock(found[0], other).replace("T", " ")} ${other}`;
    else if (found.length) line.textContent = "The clocks went back over this time, so it happened twice. Choose UTC and give the time in UTC.";
    else line.textContent = "The clocks went forward over this time, so it never happened. Check the time.";
    line.classList.toggle("error", found.length !== 1);
  };

  boxes.forEach((box) => {
    if (box.dataset.utc) box.dataset.shown = box.defaultValue;
    box.addEventListener("input", () => echo(box));
    echo(box);
  });
  select.addEventListener("change", () => {
    const before = boxes.map((box) => (box.value ? instants(box)[0] : undefined));
    zone = select.value;
    boxes.forEach((box, i) => {
      if (before[i] !== undefined) {
        const pristine = box.dataset.utc && box.value === box.dataset.shown;
        box.value = wallClock(before[i], zone);
        if (pristine) box.dataset.shown = box.value;
      }
      echo(box);
    });
  });
});

// Warn before text typed into a form marked data-unsaved is left behind, for
// example by approving or exporting a draft without saving the edits first.
const unsaved = new Set();
document.addEventListener("input", (event) => {
  const form = event.target.closest("form[data-unsaved]");
  if (form) unsaved.add(form);
});
document.addEventListener("submit", (event) => {
  if (!event.defaultPrevented) unsaved.delete(event.target);
});
window.addEventListener("beforeunload", (event) => {
  if (unsaved.size) event.preventDefault();
});
