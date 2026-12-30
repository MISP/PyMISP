from __future__ import annotations

import unittest

from io import StringIO

from pymisp.tools import SSHAuthorizedKeysObject


class TestSSHAuthorizedKeysObject(unittest.TestCase):

    def _get_keys(self, *lines: str) -> list[str]:
        obj = SSHAuthorizedKeysObject(authorized_keys_pseudofile=StringIO('\n'.join(lines)))
        return [a.value for a in obj.get_attributes_by_relation('key')]

    def test_plain_keys(self) -> None:
        self.assertEqual(self._get_keys('ssh-rsa AAAAB3rsa user@host',
                                        'ecdsa-sha2-nistp256 AAAAE2ecdsa',
                                        'ssh-ed25519  AAAAC3ed25519 two spaces'),
                         ['AAAAB3rsa', 'AAAAE2ecdsa', 'AAAAC3ed25519'])

    def test_security_keys(self) -> None:
        self.assertEqual(self._get_keys('sk-ssh-ed25519@openssh.com AAAAGsk1 a',
                                        'sk-ecdsa-sha2-nistp256@openssh.com AAAAIsk2 b'),
                         ['AAAAGsk1', 'AAAAIsk2'])

    def test_keys_with_options(self) -> None:
        self.assertEqual(self._get_keys('no-pty ssh-rsa AAAAB3nopty a',
                                        'command="/bin/sh -c id",no-pty ssh-rsa AAAAB3command b',
                                        'command="echo \\"ssh-rsa AAAAno\\" x" ssh-ed25519 AAAAC3quotes c',
                                        '\tfrom="10.0.0.1,10.0.0.2" ecdsa-sha2-nistp256 AAAAE2from d'),
                         ['AAAAB3nopty', 'AAAAB3command', 'AAAAC3quotes', 'AAAAE2from'])

    def test_lines_without_key(self) -> None:
        self.assertEqual(self._get_keys('# ssh-rsa AAAAB3comment', '#ssh-rsa AAAAB3comment', '  # ssh-rsa AAAAB3comment',
                                        '', 'ssh-rsa', 'no-pty', 'command="ssh-rsa AAAAB3unclosed'), [])
