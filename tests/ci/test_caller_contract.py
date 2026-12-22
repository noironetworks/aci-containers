"""Credential and failure-boundary tests for the actual workflow callers."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import yaml

ROOT=Path(__file__).resolve().parents[2]

class CallerContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path=next(p for p in (ROOT/'.github/workflows').glob('*') if p.name in ('opflex-images.yml','aci-containers-images.yml','acc-provision-tag-publish.yml'))
        cls.workflow=yaml.safe_load(cls.path.read_text())
        cls.acc=cls.path.name.startswith('acc-provision')

    def test_exact_cicd_pin_required_and_checked_before_credentials(self):
        text=self.path.read_text()
        self.assertNotIn('CICD_BRANCH',text)
        jobs = self.workflow['jobs']
        producer = jobs['validate-source']
        self.assertNotIn('CICD_COMMIT', self.workflow.get('env', {}))
        self.assertEqual(producer['outputs']['cicd-sha'], '${{ steps.cicd-release.outputs.sha }}')
        resolvers = [(job, step) for job in jobs.values() for step in job['steps']
                     if 'git ls-remote' in step.get('run', '')]
        self.assertEqual(len(resolvers), 1)
        self.assertIs(resolvers[0][0], producer)
        self.assertIn('ref="refs/heads/main"', resolvers[0][1]['run'].splitlines())
        for name, job in jobs.items():
            if name != 'validate-source' and any('CICD_COMMIT' in str(step) for step in job['steps']):
                self.assertEqual(job['env']['CICD_COMMIT'], '${{ needs.validate-source.outputs.cicd-sha }}')
        for job in self.workflow['jobs'].values():
            reviewed=False
            pinned_checkout=False
            for step in job['steps']:
                run=step.get('run','')
                inputs=step.get('with',{})
                if inputs.get('repository')=='noironetworks/cicd':
                    self.assertEqual(inputs['ref'],'${{ env.CICD_COMMIT }}')
                    self.assertFalse(inputs['persist-credentials'])
                    pinned_checkout=True
                if 'fetch --depth=1 origin "${CICD_COMMIT}"' in run:
                    self.assertIn('^[0-9a-f]{40}$',run)
                    self.assertIn('rev-parse HEAD)',run)
                    self.assertIn('== "${CICD_COMMIT}"',run)
                    reviewed=True
                if 'git -C cicd rev-parse HEAD' in run:
                    self.assertTrue(pinned_checkout)
                    self.assertIn('== "${CICD_COMMIT}"',run)
                    reviewed=True
                if 'secrets.' in str(step.get('env',{})):
                    self.assertTrue(reviewed,step['name'])

    def test_release_entrypoint_requires_canonical_undeleted_tag_push(self):
        condition = self.workflow['jobs']['validate-source']['if']
        for guard in ("github.event_name == 'push'", "github.event.deleted == false",
                      "github.repository == 'noironetworks/aci-containers'",
                      "startsWith(github.ref, 'refs/tags/')"):
            self.assertIn(guard, condition)

    def test_partial_image_evidence_keeps_producer_attempt(self):
        jobs = self.workflow['jobs']
        step = next(step for step in jobs['build-and-publish']['steps']
                    if step['name'] == 'Prepare immutable image evidence')
        self.assertIn("steps.build.outcome == 'success' || hashFiles('ci-artifacts/image-metadata.jsonl') != ''", step['if'])
        self.assertEqual(jobs['publish-status']['env']['EVIDENCE_RUN_ATTEMPT'],
                         '${{ needs.build-and-publish.outputs.evidence-run-attempt }}')

    def test_evidence_retains_api_run_id_number_and_attempt_separately(self):
        text=self.path.read_text()
        self.assertIn('--run-id "${GITHUB_RUN_ID}"',text)
        self.assertNotIn('--run-id "${GITHUB_RUN_NUMBER}"',text)
        self.assertIn('--run-number "${GITHUB_RUN_NUMBER}" --run-attempt "${GITHUB_RUN_ATTEMPT}"',text)

    def test_status_writer_has_only_status_credential_and_no_build_scanner(self):
        found=0
        for job in self.workflow['jobs'].values():
            self.assertNotIn('secrets.',str(job.get('env',{})))
            for step in job['steps']:
                env=step.get('env',{})
                if 'TRAVIS_TAGGER' in env:
                    found+=1
                    allowed={'TRAVIS_TAGGER'} if self.acc else {'TRAVIS_TAGGER','GITHUB_TOKEN'}
                    self.assertEqual(set(env),allowed)
                    if not self.acc:
                        self.assertEqual(env['GITHUB_TOKEN'],'${{ github.token }}')
                        self.assertEqual(job['permissions']['actions'],'read')
                    run=step['run']
                    self.assertIn('ci_evidence.py" publish',run)
                    self.assertNotRegex(run,r'trivy|docker|setup\.py|build-push|push-to-cicd-status')
                    self.assertNotIn('continue-on-error',step)
                    self.assertNotIn('||',run)
        self.assertEqual(found,1)

    def test_actual_image_evidence_step_rejects_missing_or_empty_metadata_before_helper(self):
        if self.acc:return
        build=self.workflow['jobs']['build-runtime' if 'opflex' in self.path.name else 'build-and-publish']
        prepare=next(s for s in build['steps'] if s['name']=='Prepare immutable image evidence')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);artifacts=root/'ci-artifacts';artifacts.mkdir()
            env={**os.environ,'CI_ARTIFACT_DIR':str(artifacts),'CICD_DIR':str(root/'no-helper'),
                 'IMAGE_BUILD_OUTCOME':'success','GITHUB_OUTPUT':str(root/'output')}
            for present in (False,True):
                with self.subTest(empty_file=present):
                    if present:(artifacts/'image-metadata.jsonl').write_text('')
                    result=subprocess.run(['bash','-c',prepare['run']],env=env,cwd=root,capture_output=True,text=True,timeout=10)
                    self.assertNotEqual(result.returncode,0)
                    self.assertIn('no nonempty image metadata',result.stdout+result.stderr)
                    self.assertNotIn('no-helper',result.stdout+result.stderr)
                    self.assertFalse((root/'output').exists())

    def test_actual_image_evidence_step_requires_complete_cohort_only_after_success(self):
        if self.acc:return
        job=self.workflow['jobs']['build-runtime' if 'opflex' in self.path.name else 'build-and-publish']
        prepare=next(s for s in job['steps'] if s['name']=='Prepare immutable image evidence')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);artifacts=root/'ci-artifacts';artifacts.mkdir()
            (artifacts/'image-metadata.jsonl').write_text('{}\n')
            fake=root/'python3'
            fake.write_text('#!'+sys.executable+'\nimport json,os,sys\n'
                            'open(os.environ["FIXTURE_ARGS"],"w").write(json.dumps(sys.argv[1:]))\n')
            fake.chmod(0o755)
            env={**os.environ,'PATH':str(root)+os.pathsep+os.environ['PATH'],
                 'CI_ARTIFACT_DIR':str(artifacts),'CICD_DIR':str(root/'cicd'),
                 'GITHUB_OUTPUT':str(root/'output'),'FIXTURE_ARGS':str(root/'args'),
                 'TRAVIS_TAG':'6.1.2.1','GITHUB_REPOSITORY':'noironetworks/fixture',
                 'TRAVIS_COMMIT':'a'*40,'GITHUB_RUN_ID':'123','GITHUB_RUN_NUMBER':'55',
                 'GITHUB_RUN_ATTEMPT':'1','TRAVIS_JOB_WEB_URL':'https://example.test/run/123',
                 'GITHUB_REF_NAME':'6.1.2.1','UPSTREAM_ID':'81c2369',
                 'EXPECTED_OPFLEX_BASE_DIGEST':'sha256:'+'d'*64}
            for outcome in ('success','failure'):
                with self.subTest(build_outcome=outcome):
                    env['IMAGE_BUILD_OUTCOME']=outcome
                    result=subprocess.run(['bash','-c',prepare['run']],env=env,cwd=root,capture_output=True,text=True,timeout=10)
                    self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                    args=json.loads((root/'args').read_text())
                    self.assertEqual('--expected-images' in args,outcome=='success')
                    self.assertEqual(args[args.index('--expected-build-base-digest')+1],
                                     env['EXPECTED_OPFLEX_BASE_DIGEST'])
                    self.assertIn('prepared=true',(root/'output').read_text())

    def test_pin_placeholder_and_wrong_checkout_fail_before_credentials(self):
        run=next(s['run'] for job in self.workflow['jobs'].values() for s in job['steps'] if 'run' in s and 'CICD_COMMIT must pin' in s['run'])
        start=run.index('cicd_dir=')
        script=run[start:]
        # Trim release checks after the exact-SHA verification; they are tested separately.
        script=script.split('cicd_release=',1)[0]
        with tempfile.TemporaryDirectory() as directory:
            fake=Path(directory)/'git'
            fake.write_text('#!/bin/bash\nif [[ "$*" == *"rev-parse HEAD"* ]]; then echo "${OBSERVED_SHA}"; fi\n')
            fake.chmod(0o755)
            for requested,observed,expected in [('REVIEWED_CICD_COMMIT_REQUIRED','a'*40,False),('a'*40,'b'*40,False),('a'*40,'a'*40,True)]:
                result=subprocess.run(['bash','-Eeuo','pipefail','-c',script],env={**os.environ,'PATH':directory+os.pathsep+os.environ['PATH'],'RUNNER_TEMP':directory,'CICD_COMMIT':requested,'OBSERVED_SHA':observed,'GITHUB_ENV':directory+'/env','GITHUB_OUTPUT':directory+'/out'},capture_output=True,text=True)
                self.assertEqual(result.returncode==0,expected,result.stdout+result.stderr)

    def test_status_publisher_scope_comes_from_trusted_caller_identity(self):
        job, publisher = next((job, step) for job in self.workflow['jobs'].values() for step in job['steps']
                              if 'TRAVIS_TAGGER' in step.get('env', {}))
        run = publisher['run']
        for option in ('release-tag', 'kind', 'stream', 'source-repository', 'source-sha', 'cicd-sha', 'run-id', 'run-attempt', 'images'):
            self.assertIn('--expected-' + option, run)
        self.assertIn('--expected-source-repository "${GITHUB_REPOSITORY}"', run)
        self.assertIn('--expected-source-sha "${TRAVIS_COMMIT}"', run)
        self.assertIn('--expected-cicd-sha "${CICD_COMMIT}"', run)
        self.assertIn('--expected-run-id "${GITHUB_RUN_ID}"', run)
        if self.acc:
            builder = self.workflow['jobs']['build-and-publish']
            self.assertEqual(builder['outputs']['source-sha'], '${{ steps.source.outputs.source_sha }}')
            source = next(step for step in builder['steps'] if step.get('id') == 'source')
            self.assertIn('source_sha=${tagged_commit}', source['run'])
            self.assertEqual(job['env']['TRAVIS_COMMIT'], '${{ needs.build-and-publish.outputs.source-sha }}')
            self.assertIn('--expected-kind package', run)
            self.assertIn("outputs.package-index == 'pypi'", job['env']['EXPECTED_STATUS_STREAM'])
            self.assertIn("|| ''", job['env']['EXPECTED_STATUS_IMAGES'])
        else:
            self.assertIn('--expected-kind images', run)
            self.assertIn('--expected-stream "${TRAVIS_TAG}.z"', run)
            images = re.search(r'--expected-images "([^"]+)"', run)[1].split(',')
            self.assertEqual(len(images), 1 if 'opflex' in self.path.name else 8)
            self.assertNotIn('$', ','.join(images))

if __name__=='__main__':unittest.main()
