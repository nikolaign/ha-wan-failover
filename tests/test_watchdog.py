import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import watchdog as w


class WatchdogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        cfg = json.loads((w.BASE / 'config.example.json').read_text())
        (self.base / 'config.json').write_text(json.dumps(cfg))
        p = patch.object(w, 'BASE', self.base)
        p.start()
        self.addCleanup(p.stop)
        w.configure()

    def test_ownership_matches_config_only(self):
        self.assertTrue(w.own_line('-4', 'default via 192.168.50.2 dev eth0 proto openr metric 50'))
        self.assertFalse(w.own_line('-4', 'default via 192.168.50.3 dev eth0 proto openr metric 50'))
        self.assertTrue(w.own_line('-6', 'unreachable default dev lo proto openr metric 50 pref medium'))
        self.assertFalse(w.own_line('-6', 'unreachable default dev lo proto openr metric 5 pref medium'))

    def test_conflicting_probe_rule_is_not_removed(self):
        with patch.object(w, 'probe_objects', return_value=(['5100: from all lookup main'], [])), patch.object(w, 'ip') as ip:
            with self.assertRaises(RuntimeError):
                w.clean_journal()
            ip.assert_not_called()

    def test_heartbeat_reader(self):
        script = Path(__file__).resolve().parents[1] / 'read_status.sh'
        target = self.base / script.name
        target.write_text(script.read_text())
        def read():
            return json.loads(subprocess.check_output(['sh', str(target)]))
        self.assertEqual(read()['health'], 'stale')
        with patch.object(w.os, 'getppid', return_value=999999999):
            w.write_status(True, True, False)
        self.assertEqual(read()['health'], 'runner_missing')
        self.assertEqual(read()['active'], 'fiber')
        with patch.object(w.os, 'getppid', return_value=999999999):
            w.write_status(False, True, True)
        self.assertEqual(read()['active'], 'LTE')
        old = time.time() - 130
        os.utime(self.base / 'status.json', (old, old))
        self.assertEqual(read()['health'], 'stale')

    def test_activation_never_replaces_existing_metric(self):
        with patch.object(w, 'owned', return_value=False), patch.object(w, 'ip', return_value=subprocess.CompletedProcess([], 0, 'default via 192.168.50.3 dev eth0 metric 50\n', '')) as ip:
            with self.assertRaises(RuntimeError):
                w.activate()
            self.assertEqual(ip.call_count, 1)


if __name__ == '__main__':
    unittest.main()
