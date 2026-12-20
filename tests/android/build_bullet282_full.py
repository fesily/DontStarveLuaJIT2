#!/usr/bin/env python3
"""Compatibility entry for tests/android/bullet/build.py."""
import sys

from bullet import build

if __name__ == "__main__":
    sys.exit(build.main())

# Existing overlay tools replace WRAPPER_SRC and core_sources before calling main.
sys.modules[__name__] = build
