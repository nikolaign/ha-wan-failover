import unittest
from unittest.mock import patch, MagicMock
from types import SimpleNamespace
import watchdog as w

class TestWatchdog(unittest.TestCase):
    def setUp(self):
        w.configure()

    def test_probe_does_not_modify_routes(self):
        with patch.object(w, 'ip') as ip, patch.object(w.socket, 'socket') as sock, patch.object(w, 'TLS') as tls, patch.object(w.http.client, 'HTTPResponse') as resp:
            resp.return_value.status = 200
            for _, _, mark, _ in w.LINKS:
                self.assertTrue(w.probe(mark))
            ip.assert_not_called()
            raw = sock.return_value.__enter__.return_value
            self.assertEqual([call.args[2] for call in raw.setsockopt.call_args_list], [0x40000000, 0x20000000])

    def test_empty_tables(self):
        def fake(*args, **kwargs):
            if 'rule' in args:
                return SimpleNamespace(stdout='0: from all lookup local\n5210: from all fwmark 0x80000/0xff0000 lookup main\n', stderr='', returncode=0)
            return SimpleNamespace(stdout='', stderr='Error: ipv4: FIB table does not exist.', returncode=2)
        with patch.object(w, 'ip', side_effect=fake):
            self.assertEqual(w.probe_objects(), ([], []))

    def test_static_objects(self):
        def fake(*args, **kwargs):
            if 'rule' in args:
                return SimpleNamespace(stdout='5100: from all fwmark 0x40000000 lookup 42429\n5101: from all fwmark 0x20000000 lookup 42430\n5102: from all fwmark 0x40000000 unreachable\n5103: from all fwmark 0x20000000 unreachable\n', stderr='', returncode=0)
            gw = w.PRIMARY if args[-1]=='42429' else w.BACKUP
            return SimpleNamespace(stdout=f'default via {gw} dev {w.DEV} onlink\n', stderr='', returncode=0)
        with patch.object(w, 'ip', side_effect=fake):
            rules, routes = w.probe_objects()
            self.assertEqual(len(rules),4)
            self.assertEqual(len(routes),2)

    def test_rejects_conflict(self):
        with patch.object(w, 'ip', return_value=SimpleNamespace(stdout='5100: from all lookup main\n', stderr='', returncode=0)):
            with self.assertRaises(RuntimeError): w.probe_objects()

if __name__ == '__main__': unittest.main()
