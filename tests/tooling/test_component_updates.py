import importlib.util
from pathlib import Path
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "tools/check-component-updates.py"
SPEC = importlib.util.spec_from_file_location("check_component_updates", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ComponentUpdateTests(unittest.TestCase):
    def test_version_order_is_numeric(self):
        self.assertGreater(MODULE.version_tuple("1.10.0"), MODULE.version_tuple("1.9.9"))

    def test_rejects_unexpected_version_strings(self):
        for value in ("1.2", "1.2.0-rc1", "1.2.0 && true"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                MODULE.version_tuple(value)

    def test_reads_exact_component_pin(self):
        manifest = 'dependencies:\n  espressif/brotli: "1.2.0"\n  espressif/mqtt: "1.1.0"\n'
        self.assertEqual(MODULE.current_pin(manifest, "brotli"), "1.2.0")
        self.assertEqual(MODULE.current_pin(manifest, "mqtt"), "1.1.0")
        with self.assertRaises(ValueError):
            MODULE.current_pin(manifest, "missing")

    def test_parses_wolfssl_stable_release_tags(self):
        self.assertEqual(MODULE.wolfssl_version_tuple("v5.9.2-stable"), (5, 9, 2))
        self.assertEqual(MODULE.wolfssl_version_tuple("5.10.0-stable"), (5, 10, 0))
        self.assertGreater(
            MODULE.wolfssl_version_tuple("v5.9.10-stable"),
            MODULE.wolfssl_version_tuple("v5.9.4-stable"),
        )

    def test_rejects_non_stable_wolfssl_tags(self):
        for value in ("v5.9.2", "v5.9.2-staging", "v5.9.2-stable-rc1", "latest"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                MODULE.wolfssl_version_tuple(value)

    def test_finds_pinned_tag_from_remote_refs(self):
        output = (
            "1111111111111111111111111111111111111111\trefs/tags/0.12.0\n"
            "2222222222222222222222222222222222222222\trefs/tags/0.13.0\n"
            "3333333333333333333333333333333333333333\trefs/tags/0.13.0^{}\n"
            "4444444444444444444444444444444444444444\trefs/heads/main\n"
        )
        self.assertEqual(MODULE.tag_from_ls_remote(output, "3" * 40), "0.13.0")
        self.assertEqual(MODULE.tag_from_ls_remote(output, "1" * 40), "0.12.0")
        with self.assertRaises(ValueError):
            MODULE.tag_from_ls_remote(output, "5" * 40)


if __name__ == "__main__":
    unittest.main()
