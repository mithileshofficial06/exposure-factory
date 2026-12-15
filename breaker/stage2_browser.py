"""Run desktop and phone keyboard and layout checks in Chromium."""
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Thread

from playwright.sync_api import sync_playwright, expect
from stage2_api import CFG, client, ranges, release, scan

root = Path(sys.argv[1])
shots = Path(sys.argv[2])
sys.path.insert(0, str(root))
from app.journal import Journal
from app.server import Server, make_handler
from app.service import Service


def run(base, send, browser, width):
    shots.mkdir(exist_ok=True)
    page = browser.new_page(viewport={"width": width, "height": 800})
    page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(base + "/")
               else route.abort())
    page.goto(base + "/dashboard")
    token = page.get_by_test_id("dashboard-token")
    day = page.get_by_test_id("summary-day")
    err = page.get_by_test_id("dashboard-error")
    expect(page.locator("#idle")).to_be_visible()
    expect(day).to_be_hidden()
    page.screenshot(path=shots / f"{width}-idle.png")
    page.keyboard.press("Tab")
    expect(token).to_be_focused()
    page.keyboard.type("team-a")
    page.keyboard.press("Enter")
    expect(err).to_be_visible()
    expect(day).to_be_hidden()
    page.screenshot(path=shots / f"{width}-refused.png")

    page.reload()
    token.fill("ops")
    page.get_by_test_id("dashboard-refresh").click()
    expect(page.locator("#loading")).to_be_hidden()
    print(f"{width} refresh before Open: day visible={day.is_visible()}")

    page.reload()
    held = []
    def hold(route):
        if "/summary" in route.request.url:
            held.append(route)
        else:
            route.continue_()
    page.route("**/summary", hold)
    page.keyboard.press("Tab")
    expect(token).to_be_focused()
    page.keyboard.type("ops")
    page.keyboard.press("Enter")
    expect(page.locator("#loading")).to_be_visible()
    expect(day).to_be_hidden()
    page.wait_for_timeout(200)
    assert len(held) == 1
    page.screenshot(path=shots / f"{width}-loading.png")
    held[0].continue_()
    page.unroute("**/summary", hold)
    expect(day).to_be_visible()
    page.evaluate("document.fonts.ready")
    row = page.get_by_test_id("exposure-d1/A")
    expect(row).to_be_visible()
    metrics = page.evaluate("""() => ({
          view: document.documentElement.clientWidth,
          scroll: document.documentElement.scrollWidth,
          font: getComputedStyle(document.body).fontFamily,
          fontReady: document.fonts.check('15px "Plex Mono"'),
          focus: document.activeElement.id,
          frame: document.querySelector('.row').getBoundingClientRect().right,
          lastCell: document.querySelector('.row .state').getBoundingClientRect().right
        })""")
    print(width, metrics, "dashboard day", day.inner_text())
    page.screenshot(path=shots / f"{width}-long-row.png")
    control = page.get_by_test_id("exposures-ecosystem")
    control.focus()
    control.press("End")
    expect(page.locator("#empty")).to_be_visible()
    page.screenshot(path=shots / f"{width}-empty.png")
    page.close()


with TemporaryDirectory() as data:
    journal = Journal(data)
    server = Server(("127.0.0.1", 0), make_handler(Service(journal)))
    Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    send = client(port)
    big_day = 9007199254740993
    name = "enterprise" + "p" * 54
    version = "1.0.0+" + "a" * 58
    send("/_test/reset", CFG, want=204)
    release(send, "wren", name, version, "r", day=big_day)
    ranges(send, "wren", name, "A", "2.0.0", day=big_day)
    scan(send, "d1", [dict(ecosystem="wren", package=name, version=version)], day=big_day)
    print("API day", send("/summary", token="ops")["day"])
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        for width in (1280, 390):
            run(f"http://127.0.0.1:{port}", send, browser, width)
        browser.close()
    server.shutdown()
    server.server_close()
    os.close(journal.fd)
