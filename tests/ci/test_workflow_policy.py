"""Exercise the checked-in workflow conditions and source guards without credentials or tags.

Run: python3 -m unittest discover -s tests/ci -p 'test_*.py' -v
Requires PyYAML. Fixtures never call a real git, Docker, registry, or Actions API.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[2]
class WorkflowPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.travis = yaml.safe_load((ROOT / '.travis.yml').read_text())
        files = [p for p in (ROOT / '.github/workflows').glob('*') if p.name in {
            'opflex-images.yml', 'aci-containers-images.yml', 'acc-provision-tag-publish.yml'}]
        cls.workflow = yaml.safe_load(files[0].read_text()) if files else None
        cls.workflow_text = files[0].read_text() if files else ''
        cls.repo = {'OpFlex CI': 'opflex', 'aci-containers CI': 'aci-containers', 'acc-provision CI': 'acc-provision'}[cls.workflow['name']] if cls.workflow else 'acc-provision-operator'

    def test_travis_is_unconditionally_retired(self):
        self.assertEqual(self.travis['if'], 'false')

    def test_actual_shell_blocks_parse(self):
        if not self.workflow:
            return
        for job in self.workflow['jobs'].values():
            for step in job['steps']:
                if 'run' in step:
                    script = re.sub(r'\$\{\{.*?\}\}', 'fixture', step['run'])
                    result = subprocess.run(['bash', '-n'], input=script, text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, f"{step['name']}: {result.stderr}")

    def test_actual_source_validation_guards(self):
        if not self.workflow:
            return
        jobs = self.workflow['jobs']
        job = jobs['validate-source' if self.repo in ('opflex','aci-containers') else 'build-and-publish']
        guards = [s['run'] for s in job['steps'] if 'run' in s and any(marker in s['run'] for marker in ['Trigger tag is the plain', 'tagged_commit=', 'git cat-file -t'])]
        self.assertTrue(guards)
        with tempfile.TemporaryDirectory() as directory:
            fakegit = Path(directory) / 'git'
            fakegit.write_text('''#!/bin/bash
case "$1" in
 fetch) exit 0 ;;
 cat-file) printf '%s\\n' "${FIXTURE_TAG_TYPE:-tag}" ;;
 for-each-ref) printf '%s\\n' 120126 ;;
 rev-parse)
  case "$2" in
   HEAD) printf '%s\\n' "${FIXTURE_HEAD:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}" ;;
   refs/remotes/*) printf '%s\\n' "${FIXTURE_SOURCE:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}" ;;
   *) printf '%s\\n' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
  esac ;;
 *) echo "Unexpected git operation: $*" >&2; exit 99 ;;
esac
''')
            fakegit.chmod(0o755)
            for tag, kind, head, source, expected in [
                ('6.1.1.8', 'tag', 'a'*40, 'a'*40, True),
                ('bad', 'tag', 'a'*40, 'a'*40, False),
                ('6.1.1.8-opflex-build-base', 'tag', 'a'*40, 'a'*40, False),
                ('6.1.1.8', 'commit', 'a'*40, 'a'*40, False),
                ('6.1.1.8', 'tag', 'b'*40, 'a'*40, False),
                ('6.1.1.8', 'tag', 'a'*40, 'b'*40, False),
            ]:
                env = {**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH'], 'GITHUB_REF_NAME': tag,
                       'UPSTREAM_ID': '81c2369', 'SKIP_CICD_STATUS': 'false', 'SOURCE_BRANCH': 'fixture-branch',
                       'CI_EVIDENCE_MODE': 'prepared-v1', 'EXPECTED_OPFLEX_BASE_DIGEST': 'sha256:' + 'e' * 64,
                       'SAFE_TAG': tag, 'GITHUB_ENV': directory + '/env', 'GITHUB_OUTPUT': directory + '/out',
                       'GITHUB_RUN_NUMBER': '123', 'GITHUB_REPOSITORY': f'noironetworks/{self.repo}',
                       'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_RUN_ID': '123', 'RUNNER_TEMP': directory,
                       'FIXTURE_TAG_TYPE': kind, 'FIXTURE_HEAD': head, 'FIXTURE_SOURCE': source}
                result = subprocess.run(['bash', '-c', '\n'.join(guards)], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, expected, f'{tag}/{kind}/{head}/{source}: {result.stdout} {result.stderr}')

if __name__ == '__main__':
    unittest.main()
