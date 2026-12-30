"""The browser half of hop 3: open the verify pages in headless Chromium, with the AAC
TypeScript verifier served by the org, exactly as an attendee's browser loads it.

Needs Playwright and its Chromium (`uv run --group browser playwright install chromium`);
skipped otherwise, unless HELLO_REQUIRE_BROWSER=1 (set in CI), where a missing browser fails."""

import base64
import json
import os

import pytest
from test_hops import book, links, services

REQUIRED = os.environ.get("HELLO_REQUIRE_BROWSER") == "1"
if REQUIRED:
    import playwright.sync_api as sync_api
else:
    sync_api = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:  # Chromium not installed
            if REQUIRED:
                raise
            pytest.skip(f"no Chromium for Playwright: {e}")
        yield b
        b.close()


def verdict(page) -> str:
    page.wait_for_function("!document.getElementById('verdict').textContent.startsWith('Loading')", timeout=30000)
    return page.locator("#verdict").inner_text()


def test_hop3_verifies_and_one_flipped_byte_fails(tmp_path, browser):
    with services(tmp_path) as (env, a, b):
        receipt, confirmation = links(book(a))
        page = browser.new_page()

        page.goto(receipt)
        assert verdict(page).startswith("✓ Verified")
        assert "One-sided" in page.locator("#note").inner_text()

        page.goto(confirmation)
        assert verdict(page).startswith("✓ Verified")
        assert "both sides report the same payment (settled)" in page.locator("#settlement").inner_text()
        assert page.locator("#addhalf").is_hidden()

        page.click("#tamper")
        page.wait_for_function("document.getElementById('verdict').textContent.startsWith('✗')")
        assert "capsule does not match its ID" in page.locator("#rows").inner_text()
        page.click("#tamper")  # a second click still leaves the record changed
        page.wait_for_timeout(500)
        assert verdict(page).startswith("✗")
        page.click("#reset")
        page.wait_for_function("document.getElementById('verdict').textContent.startsWith('✓')")


def test_a_record_with_no_computed_id_is_refused(tmp_path, browser):
    with services(tmp_path) as (env, a, b):
        confirmation = links(book(a))[1]
        page = browser.new_page()

        def add_a_number(route):
            response = route.fetch()
            held = response.json()
            for record in held["records"]:
                text = base64.b64decode(record["capsule"]).decode()
                record["capsule"] = base64.b64encode(text.replace("{", f'{{"x_note":{number},', 1).encode()).decode()
            route.fulfill(response=response, json=held)

        page.route("**/sets/*", add_a_number)
        for number in ("1.5", "9007199254740993", "1.0"):
            page.goto(confirmation)
            page.reload()
            assert verdict(page).startswith("✗"), number
            assert "no ID can be computed for this record" in page.locator("#rows").inner_text()
            assert "agreed" not in page.locator("body").inner_text()
            assert "report the same payment" not in page.locator("#settlement").inner_text()


# the payer's one payment record, then every record the payer sealed (the payment and the delivery)
@pytest.mark.parametrize("field, value, refused", [("leg", "payer_observed", 1), ("sealer_role", "payer", 2)])
def test_refused_records_leave_the_other_sides_claim(tmp_path, browser, field, value, refused):
    with services(tmp_path) as (env, a, b):
        confirmation = links(book(a))[1]
        page = browser.new_page()

        def add_a_number(route):
            response = route.fetch()
            held = response.json()
            for record in held["records"]:
                text = base64.b64decode(record["capsule"]).decode()
                settlement = json.loads(text).get("settlement", {})
                if settlement.get(field) == value:
                    record["capsule"] = base64.b64encode(text.replace("{", '{"x_note":1.5,', 1).encode()).decode()
            route.fulfill(response=response, json=held)

        page.route("**/sets/*", add_a_number)
        page.goto(confirmation)
        assert verdict(page).startswith("✗")
        rows = page.locator("#rows").inner_text()
        assert rows.count("no ID can be computed for this record") == refused
        assert "ID recomputed, signature verified" in rows
        said = page.locator("#settlement").inner_text()
        assert "only the payee has stated the payment" in said
        assert "both sides report" not in said
        assert page.locator("#addhalf").is_hidden()


def test_a_one_sided_payment_that_verifies_invites_the_other_half(tmp_path, browser):
    with services(tmp_path, b_evidence="off") as (env, a, b):
        page = browser.new_page()
        page.goto(links(book(a))[-1])
        assert verdict(page).startswith("✓ Verified")
        assert page.locator("#addhalf").is_visible()


def test_fallback_and_missing_set(tmp_path, browser):
    with services(tmp_path, payment="none") as (env, a, b):
        page = browser.new_page()
        page.goto(links(book(a))[1])
        assert verdict(page).startswith("✓ Verified")
        assert "no payment is recorded" in page.locator("#settlement").inner_text()
        page.goto(f"{b}/verify#set=nope")
        page.reload()
        assert "Could not check this record" in verdict(page)
