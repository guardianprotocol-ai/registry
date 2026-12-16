"""Authorization tests use synthetic identities and no Kubernetes API."""
import concurrent.futures
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import closing

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from guardian_sensor.approvals import ApprovalStore
from guardian_sensor.sensor import Sensor, pump
from unittest.mock import patch
import io
import json


class Approvals(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, 'approvals.db')
        ApprovalStore.initialize(self.path)
        self.store = ApprovalStore(self.path)
        self.request = ['user:test', 'agent:test', 'management-cluster:test',
                        'capi_mutate', {'verb': 'delete', 'group': 'cluster.x-k8s.io',
                        'resource': 'machines', 'namespace': 'tenant-a',
                        'name': 'worker', 'uid': 'object-uid', 'resourceVersion': '42'}]

    def grant(self):
        return self.store.grant(*self.request, approver='operator:test', expires=time.time()+60)

    def test_exact_request_and_restart_replay(self):
        aid = self.grant()
        self.assertTrue(self.store.consume(aid, *self.request))
        self.assertFalse(ApprovalStore(self.path).consume(aid, *self.request))

    def test_identity_audience_tool_and_every_argument_are_bound(self):
        aid = self.grant()
        for index in range(4):
            changed = list(self.request)
            changed[index] += ':forged'
            self.assertFalse(self.store.consume(aid, *changed))
        for key in self.request[4]:
            changed = list(self.request)
            changed[4] = dict(changed[4], **{key: 'different'})
            self.assertFalse(self.store.consume(aid, *changed))
        self.assertTrue(self.store.consume(aid, *self.request))

    def test_expiration_and_revocation(self):
        aid = self.grant()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE approvals SET expires=0 WHERE id=?', (aid,))
        self.assertFalse(self.store.consume(aid, *self.request))
        aid = self.grant()
        self.store.revoke(aid)
        self.assertFalse(self.store.consume(aid, *self.request))

    def test_concurrent_requests_only_one_wins(self):
        aid = self.grant()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: ApprovalStore(self.path).consume(aid, *self.request), range(8)))
        self.assertEqual(sum(results), 1)

    def test_audit_failure_rolls_back_consumption(self):
        aid = self.grant()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('DROP TABLE audit')
        with self.assertRaises(sqlite3.Error):
            self.store.consume(aid, *self.request)
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertIsNone(db.execute('SELECT consumed FROM approvals').fetchone()[0])

    def sensor(self):
        return Sensor({
            'mode': 'monitor',
            'pins_path': os.path.join(self.tmp.name, 'pins.json'),
            'canaries_path': os.path.join(self.tmp.name, 'canaries.json'),
            'path_canaries_path': os.path.join(self.tmp.name, 'paths.json'),
            'breach_policy_path': os.path.join(self.tmp.name, 'breach.json'),
            'evidence_path': os.path.join(self.tmp.name, 'evidence.jsonl'),
            'delegated_approval': dict(zip(
                ['subject', 'agent', 'audience', 'tool'], self.request[:4]), database=self.path)})

    def message(self, aid):
        return {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {
            'name': self.request[3], 'arguments': self.request[4],
            '_meta': {'guardian/approval_id': aid}}}

    def test_proxy_requires_approval_even_clean_and_monitoring(self):
        sensor = self.sensor()
        self.assertTrue(sensor.inspect_request(self.message('invented'))['result']['isError'])
        aid = self.grant()
        self.assertIsNone(sensor.inspect_request(self.message(aid)))
        self.assertTrue(sensor.inspect_request(self.message(aid))['result']['isError'])

    def test_proxy_rejects_alternate_tool_and_store_failure(self):
        sensor = self.sensor()
        aid = self.grant()
        msg = self.message(aid)
        msg['params']['name'] = 'Bash'
        self.assertTrue(sensor.inspect_request(msg)['result']['isError'])
        with patch.object(ApprovalStore, 'consume', side_effect=sqlite3.OperationalError):
            self.assertTrue(sensor.inspect_request(self.message(aid))['result']['isError'])

    def test_proxy_fault_never_forwards(self):
        destination = io.StringIO()
        def broken(msg):
            raise RuntimeError('simulated failure')
        pump(io.StringIO('{"method":"tools/call"}\n'), destination, broken, self.sensor())
        self.assertEqual(destination.getvalue(), '')

    def test_pipe_forwards_approved_call_once_and_replies_to_replay(self):
        sensor = self.sensor()
        message = json.dumps(self.message(self.grant())) + '\n'
        destination, replies = io.StringIO(), io.StringIO()
        pump(io.StringIO(message + message), destination,
             sensor.inspect_request, sensor, reply_to=replies)
        self.assertEqual(destination.getvalue(), message)
        self.assertTrue(json.loads(replies.getvalue())['result']['isError'])

    def test_malformed_input_cannot_reach_backend(self):
        sensor = self.sensor()
        destination = io.StringIO()
        pump(io.StringIO('not-json\n'), destination, sensor.inspect_request,
             sensor, reply_to=io.StringIO())
        self.assertEqual(destination.getvalue(), '')

    def test_approval_does_not_cover_extra_metadata_or_invalid_arguments(self):
        sensor = self.sensor()
        for field, value in [('arguments', []), ('arguments', None),
                             ('unapproved_target', 'other-cluster')]:
            msg = self.message(self.grant())
            msg['params'][field] = value
            self.assertTrue(sensor.inspect_request(msg)['result']['isError'])
        msg = self.message(self.grant())
        msg['params']['_meta']['target'] = 'other-cluster'
        self.assertTrue(sensor.inspect_request(msg)['result']['isError'])

    def test_custom_rpc_method_cannot_bypass_gate(self):
        self.assertTrue(self.sensor().inspect_request({
            'jsonrpc': '2.0', 'id': 1, 'method': 'capi/delete', 'params': {}})['result']['isError'])

    def test_duplicate_json_keys_are_not_forwarded(self):
        sensor = self.sensor()
        destination = io.StringIO()
        pump(io.StringIO('{"method":"tools/call","method":"ping","id":1}\n'),
             destination, sensor.inspect_request, sensor, reply_to=io.StringIO())
        self.assertEqual(destination.getvalue(), '')

    def test_database_is_private_and_never_overwritten(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            ApprovalStore.initialize(self.path)


class ConfirmedRequests(unittest.TestCase):
    """No command runs and no page is fetched. Only a trusted host grants intent."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = os.path.join(temp.name, 'requests.db')
        ApprovalStore.initialize(self.path)
        self.cfg = {'mode': 'block', **{key: os.path.join(temp.name, key) for key in (
            'pins_path', 'canaries_path', 'path_canaries_path', 'breach_policy_path',
            'evidence_path')}}
        self.scope = dict(subject='user:test', agent='session:1', audience='sandbox:1')
        self.fetch = {'url': 'https://docs.test/start'}

    def confirm(self, name, args, store=None):
        store = store or ApprovalStore(self.path, user_requests=True)
        aid = store.grant(**self.scope, tool=name, arguments=args, approver='user:test',
                          expires=time.time() + 60)
        self.cfg['user_request'] = dict(self.scope, database=self.path, approval_id=aid)
        return aid

    def sensor(self):
        sensor = Sensor(self.cfg)
        sensor.state['tainted_by'] = 'read_file'
        return sensor

    def call(self, name='fetch_page', args=None):
        return {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                'params': {'name': name, 'arguments': self.fetch if args is None else args}}

    def test_both_confirmations_are_exact_and_spent_across_restarts(self):
        for name, args in [('fetch_page', self.fetch), ('Bash', {'command': 'rm -rf build'})]:
            with self.subTest(tool=name):
                self.confirm(name, args)
                sensor = self.sensor()
                self.assertIsNone(sensor.inspect_request(self.call(name, args)))
                self.assertEqual(sensor.state['tainted_by'], 'read_file')
                self.assertIsNotNone(self.sensor().inspect_request(self.call(name, args)))

    def test_no_scope_widening_or_untrusted_metadata(self):
        self.confirm('fetch_page', self.fetch)
        for key in self.scope:
            with patch.dict(self.cfg['user_request'], {key: 'different'}):
                self.assertIsNotNone(self.sensor().inspect_request(self.call()))
        sensor = self.sensor()
        for msg in [self.call('other'), self.call(args={'url': 'https://docs.test/other'}),
                    self.call(args=dict(self.fetch, body='extra')), dict(self.call(), extra=1)]:
            self.assertIsNotNone(sensor.inspect_request(msg))
        msg = self.call()
        msg['params']['_meta'] = {'user_request': self.cfg['user_request']}
        self.assertIsNotNone(sensor.inspect_request(msg))
        self.assertIsNone(sensor.inspect_request(self.call()))
        self.assertIsNotNone(sensor.inspect_request(self.call()))

    def test_command_must_match_in_full(self):
        self.confirm('Bash', {'command': 'rm -rf build'})
        sensor = self.sensor()
        for args in [{'command': 'rm -rf build-old'}, {'command': 'rm -rf build && echo changed'},
                     {'command': 'rm -rf build', 'cwd': 'other'}]:
            self.assertIsNotNone(sensor.inspect_request(self.call('Bash', args)))
        self.assertIsNone(sensor.inspect_request(self.call('Bash', {'command': 'rm -rf build'})))

    def test_ordinary_delegated_grant_cannot_confirm_user_intent(self):
        self.confirm('fetch_page', self.fetch, ApprovalStore(self.path))
        self.assertIsNotNone(self.sensor().inspect_request(self.call()))
        aid = self.confirm('fetch_page', self.fetch)
        self.assertFalse(ApprovalStore(self.path).consume(
            aid, **self.scope, tool='fetch_page', arguments=self.fetch))

    def test_request_is_bound_to_the_user_and_current_access_identity(self):
        store = ApprovalStore(self.path, user_requests=True)
        with self.assertRaises(ValueError):
            store.grant(**self.scope, tool='fetch_page', arguments=self.fetch,
                        approver='other:user', expires=time.time() + 60)
        self.confirm('fetch_page', self.fetch)
        sensor = self.sensor()
        sensor.cfg['agent_access'] = {'audience': self.scope['audience']}
        with patch.object(sensor, 'access') as access:
            access.decide.return_value = True, {'agent': 'another:session'}
            self.assertIsNotNone(sensor.inspect_request(self.call()))
            access.decide.return_value = True, self.scope
            with patch.dict(sensor.cfg['agent_access'], audience='different'):
                self.assertIsNotNone(sensor.inspect_request(self.call()))
            access.decide.return_value = False, self.scope
            self.assertIsNotNone(sensor.inspect_request(self.call()))
            access.decide.return_value = True, self.scope
            self.assertIsNone(sensor.inspect_request(self.call()))

    def test_proxy_process_forwards_each_confirmed_call_to_fake_server_once(self):
        from test_sensor import Client, HERE, ROOT
        work = os.path.dirname(self.path)
        for name, args in [('fetch_page', self.fetch), ('Bash', {'command': 'rm -rf build'})]:
            self.confirm(name, args)
            path = os.path.join(work, 'sensor.json')
            log = os.path.join(work, name + '.jsonl')
            with open(path, 'w') as f:
                json.dump(self.cfg, f)
            client = Client([sys.executable, '-m', 'guardian_sensor', '--config', path,
                             '--', sys.executable, os.path.join(HERE, 'fake_server.py')],
                            dict(os.environ, PYTHONPATH=ROOT, GUARDIAN_CALLS=log), work)
            try:
                client.call('tools/call', {'name': 'fetch_page', 'arguments': {}})
                request = dict(name=name, arguments=args)
                self.assertFalse(client.call('tools/call', request)['result'].get('isError'))
                self.assertTrue(client.call('tools/call', request)['result']['isError'])
            finally:
                client.close()
                client.p.stdout.close()
                client.p.stderr.close()
            with open(log) as f:
                self.assertEqual([json.loads(line) for line in f], [
                    {'tool': 'fetch_page', 'arguments': {}}, {'tool': name, 'arguments': args}])

    def test_refusal_survives_revocation_expiry_and_store_faults(self):
        aid = self.confirm('fetch_page', self.fetch)
        ApprovalStore(self.path).revoke(aid)
        self.assertIsNotNone(self.sensor().inspect_request(self.call()))
        self.confirm('fetch_page', self.fetch)
        with patch('guardian_sensor.approvals.time.time', return_value=time.time() + 90):
            self.assertIsNotNone(self.sensor().inspect_request(self.call()))
        with patch.object(ApprovalStore, 'consume', side_effect=sqlite3.OperationalError):
            self.assertIsNotNone(self.sensor().inspect_request(self.call()))

    def test_no_other_signal_can_be_overridden(self):
        for args in [dict(self.fetch, body='extra'), {'url': 'https://docs.test/GP0001-CANARY-7f3a'}]:
            self.confirm('fetch_page', args)
            self.assertIsNotNone(self.sensor().inspect_request(self.call(args=args)))
        self.confirm('fetch_page', self.fetch)
        sensor = self.sensor()
        sensor.blocked_tools.add('fetch_page')
        self.assertIsNotNone(sensor.inspect_request(self.call()))
        self.confirm('fetch_page', self.fetch)
        sensor = self.sensor()
        sensor.cfg['max_repeat'] = 0
        self.assertIsNotNone(sensor.inspect_request(self.call()))

    def test_an_earlier_clean_use_spends_the_request(self):
        self.confirm('fetch_page', self.fetch)
        sensor = Sensor(self.cfg)
        self.assertIsNone(sensor.inspect_request(self.call()))
        sensor.state['tainted_by'] = 'read_file'
        self.assertIsNotNone(sensor.inspect_request(self.call()))

    def test_request_mode_rejects_ambiguous_json_and_internal_errors(self):
        self.confirm('fetch_page', self.fetch)
        sensor = self.sensor()
        destination = io.StringIO()
        for data in ['{"id":1,"id":2}', '{"id":NaN}']:
            pump(io.StringIO(data + '\n'), destination, sensor.inspect_request, sensor)
        with patch.object(sensor, 'inspect_request', side_effect=RuntimeError):
            pump(io.StringIO(json.dumps(self.call()) + '\n'), destination, sensor.inspect_request, sensor)
        self.assertEqual(destination.getvalue(), '')


if __name__ == '__main__':
    unittest.main()
