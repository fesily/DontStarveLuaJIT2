"""Compatibility command for the standalone Bullet fixture tests."""
import unittest

if __name__ == "__main__":
    from bullet import test_fixture

    unittest.main(module=test_fixture)
