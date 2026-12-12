import unittest
from unittest import mock

import acp3
import disable_updates
import enable_ssh


class ScriptTest(unittest.TestCase):
    def run_script(self, module):
        calls = []
        with mock.patch.object(acp3, "setprop", lambda *a: calls.append(("setprop",) + a)), \
             mock.patch.object(acp3, "reboot", lambda *a: calls.append(("reboot",) + a)):
            module.main(["10.0.1.1", "pw"])
        return calls

    def test_enable_ssh(self):
        self.assertEqual(self.run_script(enable_ssh), [
            ("setprop", "10.0.1.1", "pw", "dbug", "0x3000"),
            ("reboot", "10.0.1.1", "pw"),
        ])

    def test_disable_updates(self):
        self.assertEqual(self.run_script(disable_updates), [
            ("setprop", "10.0.1.1", "pw", "SUEn", "false"),
            ("reboot", "10.0.1.1", "pw"),
        ])


if __name__ == "__main__":
    unittest.main()
