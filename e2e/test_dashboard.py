"""The dashboard as a person uses it, in a real browser."""

import re
import secrets

from conftest import DASHBOARD, compose, send
from playwright.sync_api import expect


def new_ip() -> str:
    a, b, c = (1 + secrets.randbelow(250) for _ in range(3))
    return f"31.{a}.{b}.{c}"


def attack(page, uri="/products?id=1%27%20UNION%20SELECT%20password%20FROM%20users--", **kwargs):
    """Attack the shop and open the incident when it arrives. Returns the attacker's IP."""
    ip = new_ip()
    send(uri, ip, **kwargs)
    page.get_by_role("button", name=re.compile(r"Show \d+ new")).click()
    page.locator("#list button", has_text=ip).click()
    expect(page.locator("#detail .facts")).to_contain_text(ip)
    return ip


def show(page, review: str) -> None:
    page.locator("#filters select[name=review]").select_option(review)


def test_wrong_password(page, account):
    page.goto(DASHBOARD)
    page.get_by_label("Name").fill(account[0])
    page.get_by_label("Password").fill("not the password")
    page.get_by_role("button", name="Log in").click()
    expect(page.get_by_role("alert")).to_have_text("wrong name or password")
    expect(page.locator("#desk")).to_be_hidden()


def test_an_attack_on_the_shop_appears_live(desk):
    attack(desk)
    expect(desk.locator("#detail h2")).to_contain_text("SQL injection")
    expect(desk.locator(".decoded").first).to_contain_text(
        "id=1' UNION SELECT password FROM users--")


def test_a_script_in_a_request_is_only_text(desk):
    script = "<script>window.pwned=1</script><img/src=x/onerror=window.pwned=1>"
    attack(desk, f"/search?q={script}", user_agent=script)
    expect(desk.locator(".request").first).to_contain_text(script)
    assert desk.locator("#desk script, #desk img").count() == 0
    assert desk.evaluate("window.pwned") is None


def test_review_with_the_keyboard_undo_and_keep(desk):
    ip = attack(desk)
    desk.locator("#detail h2").click()          # leave any field
    desk.keyboard.press("f")
    expect(desk.locator("#toast")).to_contain_text("Marked as a false alarm.")
    desk.get_by_role("button", name="Undo").click()
    expect(desk.locator("#detail .facts")).to_contain_text(ip)
    expect(desk.locator(".verdict")).not_to_contain_text("marked this")

    desk.get_by_label("Note").fill("seen in the test")
    desk.get_by_role("button", name=re.compile("Real attack")).click()
    expect(desk.locator("#toast")).to_contain_text("Marked as a real attack.")
    desk.reload()
    show(desk, "real")
    desk.locator("#list button", has_text=ip).click()
    expect(desk.locator(".verdict")).to_contain_text("marked this as a real attack")
    expect(desk.get_by_label("Note")).to_have_value("seen in the test")


def test_it_fits_on_a_phone(desk):
    attack(desk)
    desk.set_viewport_size({"width": 375, "height": 800})
    assert desk.evaluate("document.documentElement.scrollWidth - innerWidth") <= 0
    expect(desk.get_by_role("button", name=re.compile("Real attack"))).to_be_visible()


def test_logout_ends_the_session(desk):
    desk.get_by_role("button", name="Log out").click()
    expect(desk.get_by_role("button", name="Log in")).to_be_visible()
    assert desk.request.get(f"{DASHBOARD}/api/incidents").status == 401


def test_a_restarted_server_is_noticed(desk):
    compose("stop", "dashboard")
    expect(desk.get_by_text("Not live, reconnecting")).to_be_visible(timeout=20_000)
    compose("start", "dashboard")
    expect(desk.get_by_text("Live", exact=True)).to_be_visible(timeout=40_000)
    expect(desk.get_by_role("button", name=re.compile("may be out of date"))).to_be_visible()
