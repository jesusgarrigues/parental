"""Detección del dispositivo: el nombre DNS único consultado por el navegador identifica al cliente en AdGuard."""
import os, tempfile
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
import unittest
from unittest.mock import patch

import app

CLIENTS = [{'name': 'iPhone de Jesús', 'ids': ['192.168.200.51']}, {'name': 'iMac de Emma', 'ids': ['192.168.200.60']}]
ADMIN = {'id': 1, 'role': 'admin', 'clients': []}
CHILD = {'id': 2, 'role': 'solicitante', 'clients': ['iMac de Emma']}


def fake_api(querylog):
    def api(path, payload=None, method=None, config=None):
        if path == 'clients':
            return {'clients': CLIENTS}
        if path.startswith('querylog'):
            return {'data': querylog(path)}
        raise AssertionError(path)
    return api


class DeviceTests(unittest.TestCase):
    def setUp(self):
        app.DEVICE_PROBES.clear()
        self.nodes = patch.object(app.ADGUARDS, 'nodes', return_value=[{'id': 'origin', 'name': 'Principal'}])
        self.nodes.start()

    def tearDown(self):
        self.nodes.stop()

    def probe(self, user=ADMIN):
        name = app.device_probe(user, 'id.garpei.com')['name']
        self.assertTrue(name.endswith('.id.garpei.com') and len(name) >= 30)
        return name

    def test_domain_is_derived_from_the_host_and_disabled_without_one(self):
        self.assertEqual(app.probe_domain('parental.garpei.com'), 'id.garpei.com')
        self.assertEqual(app.probe_domain('parental.garpei.com:443'), 'id.garpei.com')
        self.assertEqual(app.probe_domain('192.168.1.5:8080'), '')
        self.assertEqual(app.probe_domain('localhost:8080'), '')
        self.assertEqual(app.device_probe(ADMIN, ''), {'name': None})

    def test_client_that_asked_for_the_unique_name_is_identified(self):
        name = self.probe()
        log = lambda path: [{'client': '192.168.200.51', 'question': {'name': name}}, {'client': '192.168.200.60', 'question': {'name': 'otro.com'}}]
        with patch.object(app, 'api', fake_api(log)):
            self.assertEqual(app.device_resolve(ADMIN), {'client': 'iPhone de Jesús'})
            self.assertEqual(app.device_resolve(ADMIN), {'client': None, 'expired': True})  # un solo uso

    def test_no_answer_unknown_or_ambiguous_clients_identify_nobody(self):
        name = self.probe()
        with patch.object(app, 'api', fake_api(lambda path: [])):
            self.assertEqual(app.device_resolve(ADMIN), {'client': None})
        with patch.object(app, 'api', fake_api(lambda path: [{'client': '10.9.9.9', 'question': {'name': name}}])):
            self.assertEqual(app.device_resolve(ADMIN), {'client': None})
        both = lambda path: [{'client': '192.168.200.51', 'question': {'name': name}}, {'client': '192.168.200.60', 'question': {'name': name}}]
        with patch.object(app, 'api', fake_api(both)):
            self.assertEqual(app.device_resolve(ADMIN), {'client': None})

    def test_a_name_that_only_looks_similar_does_not_count(self):
        name = self.probe()
        log = lambda path: [{'client': '192.168.200.51', 'question': {'name': 'x' + name}}]
        with patch.object(app, 'api', fake_api(log)):
            self.assertEqual(app.device_resolve(ADMIN), {'client': None})

    def test_user_only_learns_clients_in_their_scope(self):
        name = self.probe(CHILD)
        log = lambda path: [{'client': '192.168.200.51', 'question': {'name': name}}]
        with patch.object(app, 'api', fake_api(log)):
            self.assertEqual(app.device_resolve(CHILD), {'client': None})

    def test_expired_probe_and_other_users_probe_are_ignored(self):
        name = self.probe()
        log = lambda path: [{'client': '192.168.200.51', 'question': {'name': name}}]
        with patch.object(app, 'api', fake_api(log)):
            self.assertEqual(app.device_resolve(CHILD), {'client': None, 'expired': True})
            app.DEVICE_PROBES[ADMIN['id']] = (name, 0)
            self.assertEqual(app.device_resolve(ADMIN), {'client': None, 'expired': True})


if __name__ == '__main__':
    unittest.main()
