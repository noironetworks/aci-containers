"""Exercise the actual prepared ACI workflow source gate before privileged steps."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import yaml

ROOT=Path(__file__).resolve().parents[2]

class ACIInputGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        jobs=yaml.safe_load((ROOT/'.github/workflows/aci-containers-images.yml').read_text())['jobs']
        cls.validate=jobs['validate-source']
        cls.build=jobs['build-and-publish']
        cls.guard=next(step for step in cls.validate['steps'] if step.get('id')=='source')

    def run_guard(self,expected):
        with tempfile.TemporaryDirectory(prefix='aci-input-guard-') as directory:
            directory=Path(directory)
            git=directory/'git'
            git.write_text('#!'+sys.executable+'\nimport json,os,sys\n'
                'with open(os.environ["FIXTURE_GIT_CALLS"],"a") as stream: stream.write(json.dumps(sys.argv[1:])+"\\n")\n'
                'if sys.argv[1] == "cat-file": print("tag")\n'
                'elif sys.argv[1] == "rev-parse": print("a"*40)\n'
                'elif sys.argv[1] == "for-each-ref": print("120126")\n')
            git.chmod(0o755)
            env={**os.environ,'PATH':str(directory)+os.pathsep+os.environ['PATH'],
                'GITHUB_REF_NAME':'6.1.1.8','UPSTREAM_ID':'81c2369',
                'SKIP_CICD_STATUS':'false','SOURCE_BRANCH':'fixture-branch','GITHUB_OUTPUT':str(directory/'output'),
                'GITHUB_RUN_NUMBER':'123','GITHUB_REPOSITORY':'noironetworks/aci-containers',
                'GITHUB_SERVER_URL':'https://github.com','GITHUB_RUN_ID':'7654321','RUNNER_TEMP':str(directory),
                'FIXTURE_GIT_CALLS':str(directory/'git-calls'),'FIXTURE_DIR':str(directory)}
            env.pop('EXPECTED_OPFLEX_BASE_DIGEST',None)
            if expected is not None: env['EXPECTED_OPFLEX_BASE_DIGEST']=expected
            # This sentinel models default success()-guarded later workflow steps.
            # The exact checked-in source gate executes before either can run.
            after='\ntouch "${FIXTURE_DIR}/credentials"\ntouch "${FIXTURE_DIR}/build"\n'
            result=subprocess.run(['bash','-c',self.guard['run']+after],env=env,capture_output=True,text=True,timeout=10)
            return {'code':result.returncode,'output':result.stdout+result.stderr,
                    'credentials':(directory/'credentials').exists(),'build':(directory/'build').exists(),
                    'git':(directory/'git-calls').exists(),
                    'outputs':dict(line.split('=',1) for line in (directory/'output').read_text().splitlines())
                    if (directory/'output').exists() else {}}

    def test_explicit_owner_digest_is_required_before_credentials_or_build(self):
        variable='MMR611_OPFLEX_BASE_DIGEST' if 'mmr-6.1.1' in self.validate['env']['SOURCE_BRANCH'] else 'MASTER_OPFLEX_BASE_DIGEST'
        self.assertEqual(self.validate['env']['EXPECTED_OPFLEX_BASE_DIGEST'],'${{ vars.'+variable+' }}')
        for value in (None,'','a'*64,'sha256:'+'a'*63,'sha256:'+'G'*64,'sha256:'+'a'*64+'\nother'):
            with self.subTest(value=value):
                result=self.run_guard(value)
                self.assertNotEqual(result['code'],0)
                self.assertFalse(result['credentials']);self.assertFalse(result['build']);self.assertFalse(result['git'])
                self.assertIn('require the approved EXPECTED_OPFLEX_BASE_DIGEST',result['output'])

    def test_approved_digest_is_forwarded_unchanged_after_actual_source_validation(self):
        expected='sha256:'+'d'*64
        result=self.run_guard(expected)
        self.assertEqual(result['code'],0,result['output'])
        self.assertTrue(result['credentials']);self.assertTrue(result['build']);self.assertTrue(result['git'])
        self.assertEqual(result['outputs']['base_digest'],expected)
        self.assertEqual(result['outputs']['source_sha'],'a'*40)
        self.assertEqual(result['outputs']['tag_object'],'a'*40)
        self.assertEqual(result['outputs']['date_tag'],'120126')
        self.assertEqual(result['outputs']['upstream_id'],'81c2369')

    def test_build_depends_on_the_approved_source_and_retained_inputs(self):
        self.assertEqual(self.build['needs'],['validate-source'])
        for variable, output in (('EXPECTED_OPFLEX_BASE_DIGEST','base-digest'),
                                 ('CI_EXPECTED_TAG_OBJECT','tag-object'),
                                 ('UPSTREAM_ID','upstream-id'),('GHA_DATE_TAG','date-tag')):
            self.assertEqual(self.build['env'][variable],'${{ needs.validate-source.outputs.'+output+' }}')
        self.assertNotIn('secrets.',str(self.validate))


    def test_hosted_openvswitch_base_build_propagates_docker_failure(self):
        script = ROOT / 'docker/travis/build-openvswitch-travis.sh'
        with tempfile.TemporaryDirectory(prefix='aci-ovs-build-') as directory:
            directory = Path(directory)
            docker = directory / 'docker'
            docker.mkdir()
            tools = directory / 'bin'
            tools.mkdir()
            context = docker / 'travis'
            context.mkdir()
            (context / 'Dockerfile-openvswitch-base').touch()
            docker_mock = tools / 'docker'
            docker_mock.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$FIXTURE_DOCKER_ARGS"\nexit 77\n')
            docker_mock.chmod(0o755)
            heartbeat_sleep = tools / 'sleep'
            heartbeat_sleep.write_text('#!/bin/bash\nexec /bin/sleep 0.01\n')
            heartbeat_sleep.chmod(0o755)
            calls = directory / 'docker-args'
            env = dict(os.environ, GITHUB_ACTIONS='true', PATH=str(tools) + os.pathsep + os.environ['PATH'],
                       CI_ARTIFACT_DIR=str(directory / 'artifacts'), FIXTURE_DOCKER_ARGS=str(calls))
            result = subprocess.run(['/bin/bash', str(script), 'quay.io/example', 'fixture', '--label=ci.fixture=present'],
                                    cwd=directory, env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 77, result.stdout + result.stderr)
            self.assertEqual(calls.read_text().splitlines(), [
                'build', '--label=ci.fixture=present', '-t', 'quay.io/example/openvswitch-base:fixture',
                '-f', './build/openvswitch/Dockerfile-openvswitch-base', 'build/openvswitch',
            ])
            self.assertTrue((directory / 'artifacts/openvswitch-base.log').is_file())
            self.assertFalse((directory / 'build/openvswitch/dist').exists())


if __name__=='__main__':unittest.main()
