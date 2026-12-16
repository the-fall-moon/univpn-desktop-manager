import unittest

from vpn_credentials import decode_password


class SavedPasswordTests(unittest.TestCase):
    def test_double_encoded_ascii_password(self):
        # The old writer supplied UTF-16 bytes to a text-based CredWrite wrapper.
        original = "example-9! "
        old_text = original.encode("utf-16-le").decode("ascii")
        self.assertEqual(decode_password(old_text.encode("utf-16-le")), original)

    def test_current_unicode_password(self):
        original = "  示例🔒! "
        self.assertEqual(decode_password(original.encode("utf-16-le")), original)

    def test_unrecognized_embedded_null(self):
        with self.assertRaises(ValueError):
            decode_password("bad\0format".encode("utf-16-le"))
