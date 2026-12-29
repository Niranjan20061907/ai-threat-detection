"""
Record the dashboard while the shop is visited and attacked: python tour.py <folder>

Needs the running system with its demo traffic and E2E_USER / E2E_PASSWORD.
"""

import os
import sys

from conftest import DASHBOARD
from playwright.sync_api import sync_playwright

SIZE = {"width": 1280, "height": 760}


def main(folder: str) -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(channel=os.environ.get("E2E_CHANNEL"))
        login = browser.new_context()
        login.request.post(f"{DASHBOARD}/api/login", data={
            "name": os.environ["E2E_USER"], "password": os.environ["E2E_PASSWORD"]})
        context = browser.new_context(viewport=SIZE, record_video_dir=folder,
                                      record_video_size=SIZE, storage_state=login.storage_state())
        page = context.new_page()
        page.goto(DASHBOARD)
        page.get_by_text("Live", exact=True).wait_for()
        page.wait_for_timeout(2500)
        for verdict in ("r", "r", "r"):
            if page.locator("#list button[aria-current=true]").count() == 0:
                page.keyboard.press("j")
            page.wait_for_timeout(2200)
            page.locator("#detail").evaluate("d => d.scrollBy({top: 260, behavior: 'smooth'})")
            page.wait_for_timeout(1800)
            page.keyboard.press(verdict)
        page.locator("#news").wait_for(timeout=60_000)
        page.wait_for_timeout(1200)
        page.locator("#news").click()
        page.wait_for_timeout(2500)
        page.screenshot(path=f"{folder}/dashboard.png")
        context.close()
        browser.close()


if __name__ == "__main__":
    main(sys.argv[1])
