"""Check the generated site in an isolated Chrome browser at desktop and phone widths."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
from threading import Thread

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select, WebDriverWait


def check(site):
    handler = partial(SimpleHTTPRequestHandler, directory=site)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        Thread(target=server.serve_forever, daemon=True).start()
        options = webdriver.ChromeOptions()
        options.add_argument("--headless=new")
        options.add_argument("--disable-dev-shm-usage")
        with webdriver.Chrome(options=options) as browser:
            try:
                browser.set_window_size(1440, 950)
                browser.get(f"http://127.0.0.1:{server.server_port}/")
                WebDriverWait(browser, 15).until(lambda d: d.find_elements(By.CSS_SELECTOR, ".metric"))
                assert len(browser.find_elements(By.CSS_SELECTOR, ".metric")) == 4
                assert not browser.find_element(By.ID, "error").is_displayed()
                Select(browser.find_element(By.ID, "protocol")).select_by_value("dnp3")
                rows = browser.find_elements(By.CSS_SELECTOR, "#captures tr")
                assert rows and all("DNP3" in row.text for row in rows)
                Select(browser.find_element(By.CSS_SELECTOR, ".cov-year select")).select_by_value("2028")
                buttons = browser.find_elements(By.CSS_SELECTOR, ".cov-cell")
                buttons[0].click()
                assert buttons[0].get_attribute("aria-pressed") == "true"
                assert browser.find_element(By.CSS_SELECTOR, ".cov-route-detail").text.strip()
                browser.set_window_size(390, 844)
                assert browser.execute_script("return document.documentElement.scrollWidth <= innerWidth")
                assert browser.find_element(By.CSS_SELECTOR, ".cov-route-detail").is_displayed()
            finally:
                server.shutdown()


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve())
