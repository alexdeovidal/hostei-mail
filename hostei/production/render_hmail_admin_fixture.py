"""Generate screenshots of synthetic UI only in GitHub-hosted runner.
No browser credentials, customer data, service deployment or network I/O."""
import os
import tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright
from hmail_admin_mock import AdminFixture
from hmail_admin_canary import page as canary_page
from provisioning_pool_mock import Pool,MockCustodian
from test_provisioning_pool_mock import fixture_slot

def main():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    out=Path(os.environ["RUNNER_TEMP"])/"hmail-admin-screens";out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as td:
        custodian=MockCustodian(b"visual-fixture-only-abcdefghijklmnopqrstuvwxyz")
        pool=Pool(Path(td)/"pool.db",custodian)
        for _ in range(4):
            slot=fixture_slot();pool.add_attested_slot(slot,custodian.sign(slot))
        app=AdminFixture(pool)
        token,_=app.issue_test_session("a"*32,"master")
        html=app.render(app.sessions[token])
        (out/"index.html").write_text(html)
        canary=canary_page({"observed":None,"accounts":None,"storage_bytes":None,"backup":"UNKNOWN","restore":"UNKNOWN"}).decode("utf-8")
        (out/"canary.html").write_text(canary)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(channel="chrome",headless=True)
            for name,w,h in (("desktop",1440,1060),("mobile",390,844)):
                page=browser.new_page(viewport={"width":w,"height":h})
                page.route("**/*",lambda route:route.abort())
                page.set_content(html,wait_until="domcontentloaded")
                assert page.title()=="HBox AI Admin"
                assert page.get_by_text("A caixa de entrada inteligente.",exact=True).is_visible()
                assert page.locator("header svg[aria-label='HBox AI']").is_visible()
                assert page.get_by_role("heading",name="Empresas e domínios").count()==1
                assert page.get_by_role("heading",name="Segurança, abuso e reputação").count()==1
                assert page.get_by_text("DEMONSTRAÇÃO ISOLADA").is_visible()
                assert page.get_by_role("button",name="Cadastrar empresa").is_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                page.screenshot(path=str(out/(name+".png")),full_page=True)
                page.set_content(canary,wait_until="domcontentloaded")
                assert page.title()=="HBox AI Admin"
                assert page.locator("header svg[aria-label='HBox AI']").is_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                page.screenshot(path=str(out/("canary-"+name+".png")),full_page=True)
                page.close()
            browser.close()
        pool.close()
    print("HMAIL_ADMIN_VISUAL_PASS: desktop and mobile isolated screenshots, no external network")

if __name__=="__main__":main()
