"""Build the click-through tour: one incident in Corvin, picture by picture.

Drives the real Corvin through the demo incident, photographs each screen at
desktop and phone width, and marks in each picture what was clicked to get to
the next one. The result is a folder of static files that GitHub Pages serves
(.github/workflows/tour.yml); nothing in it is committed.

Usage:
    pip install -r requirements-tour.txt && python -m scripts.build_tour [FOLDER]

FOLDER is `site` unless given. The finished tour is then clicked through in a
browser, at both widths and once without JavaScript; any fault ends in an error.
"""

from __future__ import annotations

import io
import os
import shutil
import sys
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from PIL import Image
from playwright.sync_api import Browser, Locator, Page, expect, sync_playwright

from scripts.capture_screenshots import chromium, demo_alert, demo_server, log_in, signed_post

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "docs" / "tour"
STATIC = ROOT / "app" / "static"
# What the page shows at each width; style.css changes over at the same one.
SIZES = {"wide": (1080, 700), "phone": (390, 620)}
MARGIN = 20
SHARP = 2  # pixels of a picture for each one of the page

CHAPTERS = ("The alert", "The decision", "The deadlines", "The report", "The proof")


@dataclass
class Shot:
    """One picture, and where in it the next click goes, in percent."""

    file: str
    width: int
    height: int
    spot: dict[str, float] | None = None
    dark: bool = False  # what the spot lies on, so that its line can stand out


@dataclass
class Step:
    name: str
    chapter: int
    heading: str
    text: str
    alt: str
    click: str = ""  # what the marked spot says; empty where there is nothing to click
    shots: dict[str, Shot] = field(default_factory=dict)


STEPS = [
    Step(
        "alert", 0, "An alert comes in",
        "The bank's security tools have just reported a break-in: someone took the data of 4,300 "
        "customers. Nobody had to type that in. Corvin opened an incident from the alert, and it already "
        "shows when a first report could be due.",
        "Corvin's list of incidents. The newest is a stolen customer list, with a first deadline in "
        "just under 24 hours.",
        "the incident",
    ),
    Step(
        "next", 0, "What is due, and what is missing",
        "Each incident opens with its next deadline. This one is provisional, because nobody has "
        "decided yet whether the incident must be reported. On the same screen Corvin lists what it "
        "still needs from you.",
        "The top of the incident's page: the time left for the first report, the next step, what is "
        "still missing, and a timeline of the deadlines.",
        "the missing confirmation",
    ),
    Step(
        "times", 0, "When did you find out?",
        "Deadlines run from the moment the bank became aware, so that time matters. The alert claims one, "
        "but only a person can confirm it. Cara from the compliance team does.",
        "The times of the incident. A box says that no person has confirmed when the bank became aware.",
        "Use the sender's time",
    ),
    Step(
        "check", 1, "Does it have to be reported?",
        "Corvin compares the facts with the laws that apply to this bank: DORA for IT incidents and "
        "GDPR for personal data. Until then it shows the earliest day each report could be due.",
        "The classification, not run yet, above the provisional deadlines.",
        "Run classification engine",
    ),
    Step(
        "why", 1, "Yes, and here is why",
        "Both laws want a report. Under each answer Corvin shows which rules were met and the articles "
        "they come from, so you don't have to take its word for it.",
        "The result: reportable under DORA and under GDPR, with the rules that were met and their articles.",
    ),
    Step(
        "confirm", 1, "A person decides",
        "Corvin only advises. Nothing is official until a person confirms the answer under their own name.",
        "The end of the classification, with the button that confirms it.",
        "Confirm",
    ),
    Step(
        "deadlines", 2, "The clock starts",
        "Now it is official, and the first report is due in 4 hours. The timeline shows every deadline "
        "under both laws, each counted from the moment its own law names.",
        "The top of the incident's page again: just under 4 hours left, and a timeline with the four "
        "reports that are due.",
        "Draft DORA initial notification",
    ),
    Step(
        "gaps", 3, "Two answers first",
        "A report with gaps in it can't be approved. So Corvin says beforehand what the official form "
        "still wants to know, and nobody finds out at the last minute.",
        "The part of the page with the reports. A box says that 2 answers are missing on the DORA form.",
        "Fill in the DORA form",
    ),
    Step(
        "form", 3, "The official form",
        "A DORA report has numbered fields, set by law. Corvin has filled in everything it knows and asks "
        "only for the rest. You answer once, and every later report uses it too.",
        "The DORA form, with the missing answers filled in.",
        "Save the form",
    ),
    Step(
        "draft", 3, "Make the report",
        "Nothing is missing any more, so the first report can be made. The report for the data "
        "protection authority and the notice to the customers are made the same way.",
        "The reports that Corvin can draft for this incident, by law.",
        "Draft the initial notification",
    ),
    Step(
        "approve", 3, "Read it, then approve it",
        "This is the report, in the order and wording of the official form. Cara reads it, changes what "
        "needs changing and approves the final text.",
        "The draft of the first DORA report, with the button that approves it.",
        "Approve the final text",
    ),
    Step(
        "sent", 3, "Send it, and say so",
        "Corvin never sends anything to an authority. You download the report, send it yourself and "
        "record when, with the reference you got back.",
        "The box where a report is recorded as sent, with the authority's reference filled in.",
        "Record as sent",
    ),
    Step(
        "second", 4, "A second person checks",
        "Adil, who did not send the report, checks that it reached the authority. The incident can't be "
        "closed before someone else has looked.",
        "The check that waits for a second person, with the button that settles it.",
        "It reached the authority",
    ),
    Step(
        "trail", 4, "Proof for later",
        "Who did what, and when, is in a record built so that later changes show. Corvin has just checked "
        "it from the first entry to the last. An auditor can do the same with an export, without Corvin.",
        "The audit trail: every step of this tour, and the message that the trail is intact.",
    ),
]  # fmt: skip


# Where something is on the page. A table cell is mostly room around its words.
BOX = """element => {
  const words = document.createRange();
  words.selectNodeContents(element);
  const { x, y, width, height } = (element.tagName === "TD" ? words : element).getBoundingClientRect();
  return { x, y, width, height };
}"""


def spot_in(box: dict[str, float], width: int, height: int) -> dict[str, float]:
    """Where a button lies in a picture, in percent of it. A button that is
    not wholly in the picture is an error: nobody could click it."""
    left, top = box["x"], box["y"]
    if left < 0 or top < 0 or left + box["width"] > width or top + box["height"] > height:
        raise ValueError(f"The button at {box} is not in a picture of {width} by {height}")
    return {
        "left": round(left / width * 100, 2),
        "top": round(top / height * 100, 2),
        "width": round(box["width"] / width * 100, 2),
        "height": round(box["height"] / height * 100, 2),
    }


def is_dark(picture: Image.Image, x: float, y: float) -> bool:
    """Whether the page is dark at this point."""
    point = picture.resize((1, 1), box=(x * SHARP, y * SHARP, x * SHARP + 1, y * SHARP + 1))
    return point.convert("L").tobytes()[0] < 128


def render(steps: list[Step], built: datetime) -> str:
    env = Environment(
        loader=FileSystemLoader(SOURCE), autoescape=True, undefined=StrictUndefined, trim_blocks=True
    )
    return env.get_template("index.html.j2").render(
        steps=steps, chapters=CHAPTERS, built=f"{built.day} {built:%B %Y}"
    )


class Photographer:
    """Takes the picture of each step in turn."""

    def __init__(self, page: Page, folder: Path) -> None:
        self.page, self.folder, self.left = page, folder, list(STEPS)

    def take(
        self,
        name: str,
        top: Locator | None = None,
        target: Locator | None = None,
        show: Locator | None = None,
    ) -> None:
        """`top` is what the picture starts with (the page's top without it),
        `target` what is clicked next, and `show` what has to be in the
        picture to its end, if that is more than the target."""
        step = self.left.pop(0)
        assert step.name == name, f"{name} photographed where {step.name} was next"
        assert bool(step.click) == (target is not None), f"{name}: a spot without its words, or the reverse"
        for close in self.page.locator(".flash-close").all():
            close.click()
        # Nothing but the target may look marked.
        self.page.mouse.move(0, 0)
        self.page.evaluate("document.activeElement.blur()")
        for size, (width, height) in SIZES.items():
            self.page.set_viewport_size({"width": width, "height": height})
            self._scroll(top, show or target, height)
            picture = Image.open(io.BytesIO(self.page.screenshot(animations="disabled")))
            shot = Shot(f"{step.name}-{size}.webp", width, height)
            picture.save(self.folder / shot.file, quality=86, method=6)
            if target is not None:
                box = target.evaluate(BOX)
                shot.spot = spot_in(box, width, height)
                shot.dark = is_dark(picture, box["x"] - 8, box["y"] + box["height"] / 2)
            step.shots[size] = shot
        self.page.set_viewport_size({"width": SIZES["wide"][0], "height": SIZES["wide"][1]})

    def _scroll(self, top: Locator | None, last: Locator | None, height: int) -> None:
        self.page.evaluate("scrollTo(0, 0)")
        if top is not None:
            # As a link to it would: clear of the bar that a phone keeps on top.
            top.evaluate("e => e.scrollIntoView()")
        if last is not None:
            # Further down when it would be cut off otherwise.
            last.evaluate(
                f"e => scrollBy(0, Math.max(0, e.getBoundingClientRect().bottom - {height - MARGIN}))"
            )


def photograph(browser: Browser, base: str, folder: Path) -> None:
    """One incident from the alert to the audit trail, as two people."""
    signed_post(base, demo_alert(datetime.now(UTC)))
    signed_post(
        base,
        {
            "title": "Unusual outbound traffic from the reporting database",
            "source_system": "wazuh",
            "source_reference": "WZ-118823",
            "facts": {},
        },
    )
    page = browser.new_page(device_scale_factor=SHARP)
    page.set_default_timeout(10_000)
    camera = Photographer(page, folder)

    def press(target: Locator) -> None:
        target.click()
        page.wait_for_load_state()

    log_in(page, base, "compliance@corvin.demo")
    incident = page.get_by_role("link", name="Phishing-borne exfiltration").first
    camera.take("alert", target=incident.locator("xpath=ancestor::td"))
    press(incident)
    address = page.url

    missing = page.get_by_role("link", name="A person's confirmation of the awareness time")
    camera.take("next", target=missing)
    press(missing)
    claim = page.get_by_role("button", name="Use the sender's time")
    camera.take("times", page.locator("#times"), claim)
    press(claim)

    classification = page.locator("#classification")
    run = page.get_by_role("button", name="Run classification engine")
    camera.take("check", classification, run)
    press(run)
    camera.take("why", classification)
    confirm = classification.locator("form[action$='/confirm']")
    camera.take("confirm", classification, confirm.get_by_role("button"), show=confirm)
    press(confirm.get_by_role("button"))

    report = page.get_by_role("link", name="Draft DORA initial notification")
    camera.take("deadlines", target=report)
    press(report)
    drafts = page.locator("#drafts")
    form = page.get_by_role("link", name="Fill in the DORA form")
    camera.take("gaps", drafts, form)
    press(form)
    page.get_by_label("2.7 Discovery").select_option("monitoring systems")
    page.get_by_label("2.9 Activation").select_option("yes")
    save = page.get_by_role("button", name="Save the form")
    camera.take("form", page.locator("#f-2-7-field"), save)
    press(save)

    page.goto(address)
    draft = page.get_by_role("button", name="Draft the initial notification")
    camera.take("draft", drafts, draft)
    press(draft)
    approve = page.get_by_role("button", name="Approve the final text")
    made = drafts.locator("[id^=draft-]").first
    made.get_by_text("View / edit content").click()
    camera.take("approve", made, approve)
    page.once("dialog", lambda dialog: dialog.accept())
    press(approve)
    with page.expect_download():
        page.get_by_role("button", name="Export PDF").first.click()
    page.reload()
    page.get_by_label("The authority's reference", exact=True).first.fill("2027/0042")
    record = page.get_by_role("button", name="Record as sent")
    camera.take("sent", made, record)
    press(record)

    log_in(page, base, "admin@corvin.demo")
    page.goto(address)
    agree = page.get_by_role("button", name="It reached the authority")
    camera.take("second", page.locator("#checks"), agree)
    press(agree)
    page.goto(f"{base}/audit")
    press(page.get_by_role("button", name="Verify trail"))
    camera.take("trail")
    assert not camera.left, f"Not photographed: {[step.name for step in camera.left]}"
    page.context.close()


def check(browser: Browser, folder: Path) -> None:
    """Click through the finished tour as a visitor would."""
    handler = partial(QuietHandler, directory=str(folder))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        address = f"http://127.0.0.1:{server.server_address[1]}/"
        try:
            for size, (width, height) in {"wide": (1280, 720), "phone": (390, 844)}.items():
                _click_through(browser, address, size, width, height)
            page = browser.new_context(java_script_enabled=False).new_page()
            page.goto(address)
            assert page.locator(".step:visible").count() == len(STEPS) + 1, (
                "Without JavaScript steps are hidden"
            )
            page.context.close()
        finally:
            server.shutdown()


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass


def _click_through(browser: Browser, address: str, size: str, width: int, height: int) -> None:
    page = browser.new_page(viewport={"width": width, "height": height})
    faults: list[str] = []
    page.on("pageerror", lambda error: faults.append(str(error)))
    page.on("console", lambda message: faults.append(message.text) if message.type == "error" else None)
    page.on(
        "request",
        lambda request: faults.append(f"asks {request.url}") if not request.url.startswith(address) else None,
    )
    page.goto(address)
    for step in STEPS:
        _shown(page, step.name)
        picture = page.locator(f"#{step.name} img")
        picture.evaluate("image => image.decode()")
        source = picture.evaluate("image => image.currentSrc")
        assert source.endswith(step.shots[size].file), f"{step.name} shows {source} ({size})"
        assert not page.evaluate("document.documentElement.scrollWidth > innerWidth"), (
            f"{step.name} is too wide ({size})"
        )
        spot = page.locator(f"#{step.name} .spot:visible")
        expect(spot).to_have_count(int(bool(step.click)))
        (spot if step.click else page.locator(f"#{step.name} .go")).click()
    _shown(page, "end")
    page.keyboard.press("ArrowLeft")
    _shown(page, STEPS[-1].name)
    page.go_back()
    _shown(page, "end")
    assert not faults, faults
    page.close()


def _shown(page: Page, name: str) -> None:
    """Only this step is on the page."""
    expect(page.locator(f"#{name}")).to_be_visible()
    expect(page.locator(".step:visible")).to_have_count(1)


def build(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        # Date boxes follow the language of the browser, not that of the page.
        browser = pw.chromium.launch(
            executable_path=chromium(), env={**os.environ, "LANGUAGE": "en_GB", "LANG": "en_GB.UTF-8"}
        )
        with demo_server() as base:
            photograph(browser, base, folder)
        (folder / "index.html").write_text(render(STEPS, datetime.now(UTC)), encoding="utf-8")
        for file in (
            SOURCE / "tour.css",
            SOURCE / "tour.js",
            STATIC / "fonts" / "archivo-latin.woff2",
            STATIC / "fonts" / "OFL.txt",
            STATIC / "brand" / "corvin-horizontal-midnight.svg",
            STATIC / "brand" / "favicon.svg",
        ):
            shutil.copy(file, folder)
        check(browser, folder)
        browser.close()


if __name__ == "__main__":
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "site")
    build(target)
    print(f"Built the tour in {target}: open {target / 'index.html'}")
