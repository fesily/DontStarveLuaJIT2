#!/usr/bin/env python3
"""Compatibility entry for tests/android/bullet/run.py."""
import sys

from bullet import run

if __name__ == "__main__":
    sys.exit(run.main())

# Preserve the module identity for custom scenes that replace the runner's hooks.
sys.modules[__name__] = run
