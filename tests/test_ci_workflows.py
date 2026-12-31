"""Keep workflow isolation, parallelism and immutable action references explicit."""
import fnmatch
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[1]


def workflow(name):
    return yaml.load((ROOT / '.github/workflows' / name).read_text(), Loader=yaml.BaseLoader)


def test_all_workflows_default_to_read_only_and_pin_remote_actions():
    for path in (ROOT / '.github/workflows').iterdir():
        if path.suffix in {'.yml', '.yaml'}:
            assert workflow(path.name)['permissions'] == {'contents': 'read'}

    def steps(value):
        if isinstance(value, dict):
            if 'uses' in value:
                yield value
            for child in value.values():
                yield from steps(child)
        elif isinstance(value, list):
            for child in value:
                yield from steps(child)

    for path in (ROOT / '.github').rglob('*'):
        if path.suffix not in {'.yml', '.yaml'}:
            continue
        data = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        for step in steps(data):
            action = step['uses']
            if action.startswith('./'):
                continue
            assert re.fullmatch(r'[^@\s]+@[0-9a-f]{40}', action), (path, action)
            if action.startswith('actions/checkout@'):
                assert step['with']['persist-credentials'] == 'false'


def test_independent_ci_jobs_run_in_parallel_and_evidence_retains_its_gate():
    data = workflow('tests.yml')
    for name in ('lint', 'build', 'test', 'rust-lanes', 'a2a-acceptance', 'sandbox-acceptance'):
        assert not data['jobs'][name].get('needs'), name
    assert data['jobs']['test']['strategy']['matrix']['python-version'] == ['3.10', '3.11', '3.12']
    assert set(data['jobs']['mcp-parity-acceptance']['needs']) == {'test', 'sandbox-acceptance'}
    assert data['concurrency']['cancel-in-progress'] == 'true'
    assert 'github.event.pull_request.number || github.ref' in data['concurrency']['group']


def test_doc_only_changes_do_not_trigger_validation_or_pages_publication():
    data = workflow('tests.yml')
    for event in ('push', 'pull_request'):
        patterns = data['on'][event]['paths-ignore']
        def ignored(path):
            return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)
        assert all(ignored(path) for path in ('README.md', 'docs/example.md', 'site/index.html'))
        assert not any(ignored(path) for path in (
            'pipeline/verification_policy.py', 'requirements-ci.txt', '.github/workflows/tests.yml',
            'mcpdocs/mcp_parity_plan.json', 'tests/test_ci_workflows.py'))
    assert workflow('pages.yml')['on'] == {'workflow_dispatch': ''}


def test_release_build_is_parallel_but_publication_waits_for_tests_and_build():
    data = workflow('release.yml')
    assert not data['jobs']['test'].get('needs')
    assert not data['jobs']['build'].get('needs')
    assert data['jobs']['test']['strategy']['matrix']['python-version'] == ['3.10', '3.11', '3.12']
    assert set(data['jobs']['publish-release']['needs']) == {'test', 'build'}
    assert data['jobs']['publish-release']['permissions'] == {'contents': 'write'}
    assert data['jobs']['publish-release']['if'] == "startsWith(github.ref, 'refs/tags/v')"


def test_only_publication_jobs_have_write_authority():
    expected = {('pages.yml', 'deploy'): {'pages', 'id-token'},
                ('release.yml', 'publish-release'): {'contents'}}
    actual = {}
    for path in (ROOT / '.github/workflows').glob('*.yml'):
        for name, job in workflow(path.name)['jobs'].items():
            writes = {permission for permission, mode in job.get('permissions', {}).items() if mode == 'write'}
            if writes:
                actual[path.name, name] = writes
    assert actual == expected


def test_download_caches_bind_pinned_tool_identities_and_preserve_readonly_inputs():
    data = workflow('tests.yml')
    jobs = data['jobs']
    cache_steps = [step for step in jobs['sandbox-acceptance']['steps']
                   if step.get('uses', '').startswith('actions/cache@')]
    judges = next(step for step in cache_steps if step['with']['path'] == '${{ runner.temp }}/formalspecgen-judge-downloads')
    assert "hashFiles('environments/judges.lock.json')" in judges['with']['key']
    rust = next(step for step in cache_steps if 'formalspecgen-rustup' in step['with']['path'])
    assert "hashFiles('environments/judges.lock.json')" in rust['with']['key']
    assert all('approval' not in step['with']['path'] and 'acceptance' not in step['with']['path']
               for step in cache_steps)
    check = next(step for step in jobs['sandbox-acceptance']['steps']
                 if step.get('name') == 'Install and verify locked judges')
    assert 'scripts/install_judges.py' in check['run']
    assert '--profile java --profile architecture --profile rust-bundles --profile c-cpp' in check['run']
    assert 'if' not in check  # Verification also runs on warm cache hits.
    for name, job in jobs.items():
        for step in job.get('steps', []):
            if step.get('uses', '').startswith('actions/setup-python@'):
                assert step['with']['cache'] == 'pip', name


def test_prusti_cold_download_uses_preserved_bytes_without_namespace_collision():
    import json
    spec = json.loads((ROOT / 'environments/judges.baseline.lock.json').read_text())['judges']['prusti']
    assert 'formalspecgen-judge-artifacts/releases/download/prusti-2024-03-26-1504/' in spec['url']
    assert spec['sha256'] == '1f504aa6b26169e8438c9e98624f800c20a6193a997df19768b28d8173b35057'
    job = workflow('tests.yml')['jobs']['sandbox-acceptance']
    assert not any(key in job['env'] for key in ('PRUSTI_VERSION', 'PRUSTI_SHA256', 'PRUSTI_ARCHIVE_URL'))
    step = next(step for step in job['steps'] if step.get('name') == 'Install and verify locked judges')
    assert '"prusti=$FSG_PRUSTI_ARCHIVE_URL"' in step['run']
    assert 'viperproject/prusti-dev/releases/download' not in step['run']


def test_judge_installation_and_cache_cannot_dirty_the_qualification_checkout():
    job = workflow('tests.yml')['jobs']['sandbox-acceptance']
    paths = next(step for step in job['steps'] if step.get('name') == 'Configure runner-local verifier paths')['run']
    assert 'FSG_JUDGE_PREFIX=$RUNNER_TEMP/formalspecgen-judges' in paths
    assert '$GITHUB_WORKSPACE/tools/' not in paths
    assert not any('github.workspace }}/tools/' in str(value) for value in job['env'].values())
    steps = job['steps']
    install = next(step for step in steps if step.get('name') == 'Install and verify locked judges')
    assert '--prefix "$FSG_JUDGE_PREFIX" --cache "$RUNNER_TEMP/formalspecgen-judge-downloads"' in install['run']
    check = next(step for step in steps if step.get('name') == 'Check committed checkout before qualification')
    assert check['if'] == 'always()'
    assert 'git status --short' in check['run'] and 'git status --porcelain' in check['run']
    qualify = next(step for step in steps if step.get('name') == 'Qualify scoped V2 promotion observations')
    assert steps.index(install) < steps.index(check) < steps.index(qualify)
    assert 'git restore' not in check['run'] and 'git clean' not in check['run']


def test_database_browser_is_parallel_matrix_with_locked_cached_dependencies():
    job = workflow('tests.yml')['jobs']['database-browser']
    assert not job.get('needs')
    assert job['strategy']['matrix']['node-version'] == ['22', '24']
    commands = '\n'.join(step.get('run', '') for step in job['steps'])
    assert 'npm ci --prefix pipeline/db_web --ignore-scripts' in commands
    assert '--require-hashes -r environments/browser.lock' in commands
    assert 'python -m scripts.check_database_studio' in commands
