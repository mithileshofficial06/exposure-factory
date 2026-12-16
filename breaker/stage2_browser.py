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
    refresh = page.get_by_test_id("dashboard-refresh")
    expect(refresh).to_be_disabled()
    refresh.evaluate("(button) => button.click()")
    expect(day).to_be_hidden()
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
    expect(page.get_by_role("status")).to_have_text("Reading the fleet.")
    expect(day).to_be_hidden()
    page.wait_for_timeout(200)
    assert len(held) == 1
    page.screenshot(path=shots / f"{width}-loading.png")
    held[0].continue_()
    page.unroute("**/summary", hold)
    expect(day).to_have_text("9007199254740993")
    page.evaluate("document.fonts.ready")
    row = page.get_by_test_id("exposure-d1/A")
    expect(row).to_be_visible()
    expect(page.get_by_test_id("exposure-d1/A-due")).to_have_text("9007199254741000")
    metrics = page.evaluate("""() => ({
          view: document.documentElement.clientWidth,
          scroll: document.documentElement.scrollWidth,
          font: getComputedStyle(document.body).fontFamily,
          fontReady: document.fonts.check('15px "Plex Mono"'),
          focus: document.activeElement.id,
          frame: document.querySelector('.row').getBoundingClientRect().right,
          lastCell: document.querySelector('.row .state').getBoundingClientRect().right
        })""")
    assert metrics["view"] == metrics["scroll"] == width, metrics
    assert metrics["lastCell"] <= metrics["frame"] <= width, metrics
    assert metrics["fontReady"], metrics
    for cell in row.locator(":scope > span").all():
        assert cell.evaluate("(node) => node.scrollWidth <= node.clientWidth"), cell.inner_text()
    expect(page.get_by_role("status")).to_have_text("Fleet loaded: 1 open exposures.")
    print(width, metrics, "dashboard day", day.inner_text())
    page.screenshot(path=shots / f"{width}-long-row.png")
    control = page.get_by_test_id("exposures-ecosystem")
    control.focus()
    control.press("End")
    expect(page.locator("#empty")).to_be_visible()
    page.screenshot(path=shots / f"{width}-empty.png")
    with page.expect_request(lambda req: "ecosystem=crane" in req.url):
        page.get_by_test_id("dashboard-refresh").click()
    expect(page.locator("#empty")).to_be_visible()
    assert control.input_value() == "crane" and token.input_value() == "ops"
    token.fill("team-a")
    token.press("Enter")
    expect(err).to_be_visible()
    expect(day).to_be_hidden()
    expect(page.get_by_test_id("dashboard-refresh")).to_be_disabled()
    page.reload()
    pending = []

    def hold_first_summary(route):
        pending.append(route)

    page.route("**/summary", hold_first_summary)
    token.fill("ops")
    with page.expect_request("**/summary"):
        token.press("Enter")
    expect(page.locator("#loading")).to_be_visible()
    control.focus()
    control.press("End")
    assert control.input_value() == "crane"
    expect(day).to_be_hidden()
    page.wait_for_timeout(100)
    assert len(pending) == 1
    page.unroute("**/summary", hold_first_summary)
    with page.expect_request("**/exposures?limit=50&ecosystem=crane"):
        pending[0].continue_()
    expect(day).to_have_text("9007199254740993")
    expect(row).to_be_hidden()
    expect(page.locator("#empty")).to_be_visible()
    print(f"{width} filter during first Open: crane selected and only matching results shown")
    page.screenshot(path=shots / f"{width}-filter-during-open.png")

    control.select_option("wren")
    expect(row).to_be_visible()
    pending.clear()
    wren_query = "**/exposures?limit=50&ecosystem=wren"
    page.route(wren_query, hold_first_summary)
    with page.expect_request(wren_query):
        page.get_by_test_id("dashboard-refresh").click()
    expect(page.locator("#loading")).to_be_visible()
    control.focus()
    control.press("End")
    assert control.input_value() == "crane"
    expect(page.locator("#empty")).to_be_visible()
    assert len(pending) == 1
    with page.expect_response(wren_query):
        pending[0].continue_()
    page.evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
    expect(row).to_be_hidden()
    expect(page.locator("#empty")).to_be_visible()
    print(f"{width} filter during Refresh: late wren response did not replace crane")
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
