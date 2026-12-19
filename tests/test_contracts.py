import unittest
from guardian.contracts import Task, Result, Status


class Contracts(unittest.TestCase):
    def test_boundary(self):
        task = Task("one", "w", "review", "demo", "a", "local", "zone", "help", 100, "b", "c", "k")
        raw = task.encode()
        self.assertEqual(Task.parse(raw), task)
        for value in (raw+b" "*65536, b"[]", b"{", b"\xff", b"["*2000,
                      raw.replace(b'1.0', b'2.0'), raw.replace(b'100', b'true'),
                      raw.replace(b'100', b'NaN'), raw.replace(b'100', b'1e999'),
                      b'{"purpose":"demo",'+raw[1:], b'{"admin":true,'+raw[1:]):
            with self.assertRaises(ValueError):
                Task.parse(value)
        with self.assertRaises(ValueError):
            Result("one", "provider", Status.SUCCEEDED)
