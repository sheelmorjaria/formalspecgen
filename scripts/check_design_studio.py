"""Real local browser acceptance for traceable Design Studio previews."""
import json
import hashlib
import os
from pathlib import Path
import subprocess
from threading import Thread

from playwright.sync_api import sync_playwright
from pipeline.design_studio import make_server


def exercise(page, url):
    errors=[]
    page.on('pageerror',lambda error:errors.append(str(error)))
    page.goto(url)
    page.set_default_timeout(60000)
    def ready():
        page.wait_for_function("() => document.getElementById('json').disabled === false || !document.getElementById('error').hidden")
        assert page.locator('#error').is_hidden(),page.locator('#error').inner_text()
        assert page.locator('#diagram svg').count()==1
    ready()
    observed=[]
    for view in ('class','erd','state'):
        page.locator('#view').select_option(view)
        page.locator('#example').click()
        ready()
        page.locator('#element').select_option(index=1)
        page.locator('#trace').click()
        page.wait_for_function("() => document.getElementById('details').textContent.includes('captured_sources')")
        detail=json.loads(page.locator('#details').inner_text())
        assert detail['claim']=='NO_PROOF' and detail['review']=='NOT_AUTHENTICATED'
        assert detail['captured_sources']
        with page.expect_download() as download:
            page.locator('#svg').click()
        assert Path(download.value.path()).read_text().lstrip().startswith('<')
        with page.expect_download() as download:
            page.locator('#json').click()
        data=json.loads(Path(download.value.path()).read_text())
        assert data['preview_only'] and not data['durable_publication']
        observed.append({'view':view,'input_sha256':data['diagram']['input_sha256'],
                         'nodes':len(data['diagram']['nodes']),'edges':len(data['diagram']['edges'])})
    page.locator('#source').fill('{}')
    assert page.locator('#json').is_disabled()
    page.locator('#generate').click()
    page.locator('#error').wait_for(state='visible')
    assert page.locator('#diagram svg').count()==0
    page.locator('#database').click()
    page.wait_for_function("() => document.getElementById('studio') && !document.getElementById('studio').hasAttribute('inert')")
    assert not errors,errors
    return observed


if __name__=='__main__':
    server,url=make_server()
    with server,sync_playwright() as p:
        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        browser=p.chromium.launch(executable_path=os.getenv('CHROMIUM_BIN'))
        try:
            observed=exercise(browser.new_page(accept_downloads=True),url)
            if os.getenv('FORMALSPECGEN_DESIGN_BROWSER_REPORT'):
                root=Path(__file__).resolve().parents[1]
                revision=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
                Path(os.environ['FORMALSPECGEN_DESIGN_BROWSER_REPORT']).write_text(json.dumps({
                    'schema':'formalspecgen-design-browser-acceptance-v1','revision':revision,
                    'tree':subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=root,text=True).strip(),
                    'working_tree_clean':not bool(subprocess.check_output(['git','status','--porcelain'],cwd=root,text=True).strip()),
                    'source_sha256':{str(path.relative_to(root)):hashlib.sha256(path.read_bytes()).hexdigest()
                        for path in [root/'pipeline/design_studio.py',root/'pipeline/db_studio.py',
                            *sorted((root/'pipeline/diagramming').glob('*.py')),
                            *sorted((root/'pipeline/design_web').glob('*.*'))]},
                    'claim':'NO_PROOF','scope':'local-preview-and-navigation-only','observed':observed},indent=2)+'\n')
            print('Design Studio browser acceptance passed: class, ER, state, source navigation, export, stale-view clearing and database handoff')
        finally:
            browser.close();server.shutdown();thread.join(timeout=5)
