# Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
# or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
# https://securityonion.net/license; you may not use this file except in compliance with the
# Elastic License 2.0.

# soup is a bash script, so the portgroup surgery remove_influxdb_overrides performs while it
# strips InfluxDB settings out of local pillars cannot be imported the way the sbin Python
# tools can. These tests extract the two functions that do that work, rewrite soup's hardcoded
# pillar path into a temp tree, run them under bash with the repo's so-yaml.py on PATH, and
# read back the pillar and the entries soup queued for its final message. Queue entries are
# printed with a marker so they can be told apart from the progress echoes the functions
# emit themselves. The local SOC Salt override loop from post_to_4.0.0 is extracted the same
# way, with its scanned directory rewritten. check_influxdb_consent runs against a stub docker
# on PATH and a temp directory in place of /nsm/influxdb.

import os
import subprocess
import sys
import tempfile
import unittest

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
SOUP = os.path.join(HERE, 'soup')

PILLAR_ROOT = '/opt/so/saltstack/local/pillar'
SOC_SALT_ROOT = '/opt/so/saltstack/local/salt/soc'
INFLUXDB_DATA_DIR = '/nsm/influxdb'
QUEUE_MARKER = 'QUEUE\t'

FIREWALL_PILLAR = 'firewall/soc_firewall.sls'


def soup_lines():
    with open(SOUP) as handle:
        return handle.read().splitlines()


def extract_function(lines, name):
    header = '%s() {' % name
    if header not in lines:
        raise AssertionError('soup no longer defines %s() {' % name)
    start = lines.index(header)
    for end in range(start + 1, len(lines)):
        if lines[end] == '}':
            return '\n'.join(lines[start:end + 1])
    raise AssertionError('soup function %s is not terminated' % name)


def extract_soc_override_loop(lines):
    start = None
    for index, line in enumerate(lines):
        if line.strip() == 'while IFS= read -r override; do':
            start = index
            break
    if start is None:
        raise AssertionError('soup no longer loops over local SOC Salt overrides')
    for end in range(start + 1, len(lines)):
        if 'done < <(grep -rli influx' in lines[end]:
            return '\n'.join(lines[start:end + 1])
    raise AssertionError('the local SOC Salt override loop in soup is not terminated')


def extract_getopts_loop(lines):
    header = 'while getopts ":b:f:iy" opt; do'
    if header not in lines:
        raise AssertionError('soup no longer parses its options with getopts')
    start = lines.index(header)
    for end in range(start + 1, len(lines)):
        if lines[end] == 'done':
            return '\n'.join(lines[start:end + 1])
    raise AssertionError('the soup getopts loop is not terminated')


def emit_queue_script():
    return ('if ((${#FINAL_MESSAGE_QUEUE[@]})); then\n'
            '  for _msg in "${FINAL_MESSAGE_QUEUE[@]}"; do printf \'' + QUEUE_MARKER + '%s\\n\' "$_msg"; done\n'
            'fi')


def run_bash(script, stdin='', extra_path=None, extra_env=None):
    env = dict(os.environ)
    env.pop('SOUP_INFLUXDB_ACCEPTED', None)
    env['PATH'] = os.pathsep.join([p for p in [extra_path, HERE, os.path.dirname(sys.executable),
                                               env.get('PATH', '')] if p])
    env.update(extra_env or {})
    proc = subprocess.run(['bash', '-c', script], capture_output=True, text=True, env=env, input=stdin)
    queue = [line[len(QUEUE_MARKER):] for line in proc.stdout.splitlines() if line.startswith(QUEUE_MARKER)]
    echoes = [line for line in proc.stdout.splitlines() if not line.startswith(QUEUE_MARKER)]
    return {'returncode': proc.returncode, 'stdout': proc.stdout, 'stderr': proc.stderr,
            'queue': queue, 'echoes': echoes}


def run_remove_influxdb_overrides(pillar_files):
    """Write the given {relative path: content} pillar files into a temp tree, run
    remove_influxdb_overrides over them under bash, and return the run plus the files'
    parsed and raw contents afterwards."""
    with tempfile.TemporaryDirectory() as tmp:
        pillar_dir = os.path.join(tmp, 'pillar')
        paths = {}
        for rel, content in pillar_files.items():
            path = os.path.join(pillar_dir, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w') as handle:
                handle.write(content)
            paths[rel] = path
        lines = soup_lines()
        script = '\n'.join([
            'declare -a FINAL_MESSAGE_QUEUE=()',
            extract_function(lines, 'influxdb_pillar_parses'),
            extract_function(lines, 'remove_influxdb_overrides').replace(PILLAR_ROOT, pillar_dir),
            'remove_influxdb_overrides',
            emit_queue_script(),
        ])
        result = run_bash(script)
        result['files'] = paths
        result['raw'] = {}
        result['pillar'] = {}
        for rel, path in paths.items():
            with open(path) as handle:
                raw = handle.read()
            result['raw'][rel] = raw
            try:
                result['pillar'][rel] = yaml.safe_load(raw)
            except yaml.YAMLError as err:
                result['pillar'][rel] = 'UNPARSEABLE: %s' % err
        return result


def firewall_pillar(chains, role='manager', portgroups=None):
    """Build a minimal firewall pillar: chains maps chain name to {hostgroup: portgroups list}."""
    chain_config = {}
    for chain, hostgroups in chains.items():
        hostgroup_config = {}
        for hostgroup, items in hostgroups.items():
            hostgroup_config[hostgroup] = {'portgroups': list(items)}
        chain_config[chain] = {'hostgroups': hostgroup_config}
    firewall = {'role': {role: {'chain': chain_config}}}
    if portgroups is not None:
        firewall['portgroups'] = portgroups
    return {'firewall': firewall}


def note_for(pillar_file, change):
    return 'NOTE: In %s, %s.' % (pillar_file, change)


def role_change(role, chain, hostgroup):
    return 'removed influxdb from firewall.role.%s.chain.%s.hostgroups.%s.portgroups' % (role, chain, hostgroup)


def soc_override_warning(path):
    return ('WARNING: %s overrides the default SOC Salt files and still mentions InfluxDB. '
            'Remove the influxdb module and tool from it.' % path)


class TestExtraction(unittest.TestCase):

    def test_functions_extract_whole_bodies(self):
        lines = soup_lines()
        parses = extract_function(lines, 'influxdb_pillar_parses')
        self.assertIn('influxdb_pillar_parses() {', parses)
        self.assertIn('FINAL_MESSAGE_QUEUE+=', parses)
        remover = extract_function(lines, 'remove_influxdb_overrides')
        self.assertIn('remove_influxdb_overrides() {', remover)
        self.assertIn('POSTGRES_HOSTGROUPS', remover)
        self.assertTrue(remover.endswith('\n}'), 'extraction must stop at the closing brace')

    def test_soc_override_loop_extracted(self):
        loop = extract_soc_override_loop(soup_lines())
        self.assertIn('while IFS= read -r override; do', loop)
        self.assertIn('done < <(grep -rli influx', loop)


class TestBashSyntax(unittest.TestCase):

    def test_soup_parses(self):
        proc = subprocess.run(['bash', '-n', SOUP], capture_output=True, text=True)
        self.assertEqual(0, proc.returncode, proc.stderr)


class TestRemoveInfluxdbOverrides(unittest.TestCase):

    def run_firewall_pillar(self, pillar):
        files = {FIREWALL_PILLAR: yaml.safe_dump(pillar, sort_keys=False)}
        return run_remove_influxdb_overrides(files)

    def portgroups(self, result, chain, hostgroup, role='manager'):
        return result['pillar'][FIREWALL_PILLAR]['firewall']['role'][role]['chain'][chain]['hostgroups'][hostgroup]['portgroups']

    def test_docker_user_node_hostgroup_loses_influxdb_and_gains_postgres(self):
        result = self.run_firewall_pillar(firewall_pillar({'DOCKER-USER': {'sensor': ['beats', 'influxdb']}}))
        self.assertIn('Removing InfluxDB settings from %s.' % result['files'][FIREWALL_PILLAR], result['echoes'])
        self.assertEqual(['beats', 'postgres'], self.portgroups(result, 'DOCKER-USER', 'sensor'))
        expected = note_for(result['files'][FIREWALL_PILLAR], role_change('manager', 'DOCKER-USER', 'sensor') + ' and added postgres')
        self.assertIn(expected, result['queue'])

    def test_docker_user_non_node_hostgroup_loses_influxdb_without_postgres(self):
        result = self.run_firewall_pillar(firewall_pillar({'DOCKER-USER': {'analyst': ['nginx', 'influxdb']}}))
        self.assertEqual(['nginx'], self.portgroups(result, 'DOCKER-USER', 'analyst'))
        expected = note_for(result['files'][FIREWALL_PILLAR], role_change('manager', 'DOCKER-USER', 'analyst'))
        self.assertIn(expected, result['queue'])
        for entry in result['queue']:
            self.assertNotIn('and added postgres', entry)

    def test_list_without_influxdb_is_untouched_and_unnoted(self):
        pillar = firewall_pillar({'DOCKER-USER': {'searchnode': ['beats'], 'sensor': ['beats', 'influxdb']}},
                                 portgroups={'influxdb': ['8086:8086/tcp']})
        result = self.run_firewall_pillar(pillar)
        self.assertEqual(['beats'], self.portgroups(result, 'DOCKER-USER', 'searchnode'))
        for entry in result['queue']:
            self.assertNotIn('searchnode', entry)

    def test_postgres_is_not_added_twice(self):
        pillar = firewall_pillar({'DOCKER-USER': {'heavynode': ['postgres', 'influxdb'],
                                                  'receiver': ['postgres']}})
        result = self.run_firewall_pillar(pillar)
        self.assertEqual(['postgres'], self.portgroups(result, 'DOCKER-USER', 'heavynode'))
        heavy_note = note_for(result['files'][FIREWALL_PILLAR], role_change('manager', 'DOCKER-USER', 'heavynode'))
        self.assertIn(heavy_note, result['queue'])
        self.assertNotIn(heavy_note + ' and added postgres.', result['queue'])
        self.assertEqual(['postgres'], self.portgroups(result, 'DOCKER-USER', 'receiver'))
        for entry in result['queue']:
            self.assertNotIn('receiver', entry)

    def test_non_docker_user_chain_loses_influxdb_without_postgres(self):
        result = self.run_firewall_pillar(firewall_pillar({'INPUT': {'sensor': ['beats', 'influxdb']}}))
        portgroups = self.portgroups(result, 'INPUT', 'sensor')
        self.assertEqual(['beats'], portgroups)
        self.assertNotIn('postgres', portgroups)
        expected = note_for(result['files'][FIREWALL_PILLAR], role_change('manager', 'INPUT', 'sensor'))
        self.assertIn(expected, result['queue'])
        for entry in result['queue']:
            self.assertNotIn('and added postgres', entry)

    def test_failed_python_step_keeps_roles_and_warns(self):
        pillar = {'firewall': {'portgroups': {'influxdb': ['8086:8086/tcp']},
                               'role': {'manager': ['not', 'a', 'mapping']}}}
        result = self.run_firewall_pillar(pillar)
        pillar_file = result['files'][FIREWALL_PILLAR]
        # the earlier so-yaml.py remove reformats the file, so compare firewall.role parsed, not raw
        self.assertEqual({'manager': ['not', 'a', 'mapping']}, result['pillar'][FIREWALL_PILLAR]['firewall']['role'])
        self.assertIn('WARNING: Unable to update firewall roles in %s.' % pillar_file, result['stderr'])
        self.assertIn('WARNING: Unable to update firewall roles in %s; remove influxdb from its portgroup lists '
                      'manually.' % pillar_file, result['queue'])
        for entry in result['queue']:
            self.assertNotIn('and added postgres', entry)

    def test_influxdb_portgroup_definition_is_removed(self):
        pillar = firewall_pillar({'DOCKER-USER': {'sensor': ['beats', 'influxdb']}},
                                 portgroups={'influxdb': ['8086:8086/tcp'], 'postgres': ['5432:5432/tcp']})
        result = self.run_firewall_pillar(pillar)
        portgroups = result['pillar'][FIREWALL_PILLAR]['firewall']['portgroups']
        self.assertNotIn('influxdb', portgroups)
        self.assertIn('postgres', portgroups)

    def test_unparseable_pillar_is_skipped_with_warning(self):
        content = 'firewall: [influxdb\n'
        result = run_remove_influxdb_overrides({FIREWALL_PILLAR: content})
        pillar_file = result['files'][FIREWALL_PILLAR]
        self.assertEqual(content, result['raw'][FIREWALL_PILLAR])
        self.assertEqual([], result['echoes'])
        self.assertIn('WARNING: Unable to parse %s, so its InfluxDB settings were not removed. Fix the file, '
                      'then remove them manually.' % pillar_file, result['queue'])
        self.assertIn('WARNING: Unable to parse %s; its InfluxDB settings were not removed.' % pillar_file,
                      result['stderr'])


class TestCheckInfluxdbConsent(unittest.TestCase):

    def run_consent(self, version='3.0.0', container=False, data=False, unattended=False, accepted=False,
                    answer=''):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, 'bin')
            os.makedirs(bin_dir)
            docker = os.path.join(bin_dir, 'docker')
            with open(docker, 'w') as handle:
                handle.write('#!/bin/bash\nexit %d\n' % (0 if container else 1))
            os.chmod(docker, 0o755)
            data_dir = os.path.join(tmp, 'influxdb')
            os.makedirs(data_dir)
            if data:
                with open(os.path.join(data_dir, 'engine'), 'w') as handle:
                    handle.write('data')
            function = extract_function(soup_lines(), 'check_influxdb_consent').replace(INFLUXDB_DATA_DIR, data_dir)
            script = '\n'.join([
                'INSTALLEDVERSION=%s' % version,
                'NEWVERSION=4.0.0',
                'UNATTENDED=%s' % ('true' if unattended else ''),
                'trap \'echo "ERR_HANDLED=$ERR_HANDLED"; echo "ACCEPTED=$SOUP_INFLUXDB_ACCEPTED"\' EXIT',
                function,
                'check_influxdb_consent',
                'echo "RETURNED=$?"',
            ])
            extra_env = {'SOUP_INFLUXDB_ACCEPTED': 'true'} if accepted else None
            return run_bash(script, stdin=answer + '\n', extra_path=bin_dir, extra_env=extra_env)

    def test_already_on_4_returns_without_prompt(self):
        result = self.run_consent(version='4.0.0', container=True, data=True)
        self.assertEqual(0, result['returncode'])
        self.assertIn('RETURNED=0', result['echoes'])
        self.assertNotIn('removes InfluxDB', result['stdout'])

    def test_no_container_and_no_data_returns_without_prompt(self):
        result = self.run_consent()
        self.assertEqual(0, result['returncode'])
        self.assertIn('RETURNED=0', result['echoes'])
        self.assertNotIn('removes InfluxDB', result['stdout'])

    def test_unattended_without_accept_exits_handled(self):
        result = self.run_consent(container=True, unattended=True)
        self.assertEqual(1, result['returncode'])
        self.assertNotIn('RETURNED=0', result['echoes'])
        self.assertIn('ERR_HANDLED=true', result['echoes'])
        self.assertIn('rerun your original soup command with -i added.', result['stdout'])

    def test_unattended_with_accept_returns(self):
        result = self.run_consent(data=True, unattended=True, accepted=True)
        self.assertEqual(0, result['returncode'])
        self.assertIn('RETURNED=0', result['echoes'])

    def test_interactive_decline_exits_without_error(self):
        result = self.run_consent(container=True, answer='n')
        self.assertEqual(0, result['returncode'])
        self.assertNotIn('RETURNED=0', result['echoes'])
        self.assertIn('Upgrade cancelled. No data was removed.', result['echoes'])
        self.assertIn('ACCEPTED=', result['echoes'])

    def test_interactive_accept_exports_acceptance(self):
        result = self.run_consent(data=True, answer='y')
        self.assertEqual(0, result['returncode'])
        self.assertIn('RETURNED=0', result['echoes'])
        self.assertIn('ACCEPTED=true', result['echoes'])


class TestGetopts(unittest.TestCase):

    def test_i_option_exports_influxdb_acceptance(self):
        script = '\n'.join([
            'set -- -i',
            extract_getopts_loop(soup_lines()),
            'bash -c \'echo "ACCEPTED=$SOUP_INFLUXDB_ACCEPTED"\'',
        ])
        result = run_bash(script)
        self.assertEqual(0, result['returncode'], result['stderr'])
        self.assertIn('ACCEPTED=true', result['echoes'])


class TestPostTo400SocOverrides(unittest.TestCase):

    def run_soc_override_loop(self, soc_root):
        loop = extract_soc_override_loop(soup_lines()).replace(SOC_SALT_ROOT, soc_root)
        script = '\n'.join(['declare -a FINAL_MESSAGE_QUEUE=()', loop, emit_queue_script()])
        return run_bash(script)

    def test_only_files_mentioning_influx_warn(self):
        files = {
            'soc_soc.sls': 'soc:\n  config:\n    server:\n      modules:\n        influxdb:\n          enabled: true\n',
            'tools/InFlUxDb.py': '# the INFLUXdb client tool\n',
            'soc_health.sls': 'soc:\n  config:\n    server:\n      nav:\n        - health\n',
        }
        with tempfile.TemporaryDirectory() as tmp:
            soc_root = os.path.join(tmp, 'salt', 'soc')
            expected = []
            for rel, content in files.items():
                path = os.path.join(soc_root, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'w') as handle:
                    handle.write(content)
                if 'influx' in content.lower():
                    expected.append(soc_override_warning(path))
            result = self.run_soc_override_loop(soc_root)
            self.assertEqual(sorted(expected), sorted(result['queue']))

    def test_missing_soc_dir_queues_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_soc_override_loop(os.path.join(tmp, 'absent'))
            self.assertEqual([], result['queue'])
            self.assertEqual('', result['stdout'])


if __name__ == '__main__':
    unittest.main()
