"""Run the packaged AMD64 fixtures in a fresh Windows process."""

import ctypes
from pathlib import Path
import sys


def check_shared_state(physical: ctypes.CDLL, plugin: ctypes.CDLL) -> None:
    nested = physical.plugin_tick
    nested.argtypes = []
    nested.restype = ctypes.c_int
    direct = plugin.plugin_tick
    direct.argtypes = [ctypes.c_void_p]
    direct.restype = ctypes.c_int
    # Inspect increments the base provider's counter, visible through both import paths.
    results = (nested(), direct(None), nested(), direct(None), nested())
    if results != (42, 42, 43, 43, 44):
        raise RuntimeError(f"Unexpected provider state: {results}")
    print("Shared physical provider:", results)


def main(directory: Path) -> None:
    if sys.platform != "win32" or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise SystemExit("Requires 64-bit Windows Python")

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    loaded = kernel.GetModuleHandleW
    loaded.argtypes = [ctypes.c_wchar_p]
    loaded.restype = ctypes.c_void_p
    for name in ("DstSDK.dll", "dst-sdk-core.dll"):
        if loaded(name):
            raise RuntimeError(f"Unexpected preloaded module: {name}")

    # Resolve dependencies only from the fixture directory and System32.
    def load(name: str) -> ctypes.CDLL:
        return ctypes.CDLL(str(directory / name), winmode=0x100 | 0x800)

    physical = load("physical_plugin.dll")
    for name in ("DstSDK.dll", "dst-sdk-core.dll"):
        if not loaded(str(directory / name)):
            raise RuntimeError(f"Expected dependency not loaded: {directory / name}")

    check_shared_state(physical, load("plugin.dll"))

    # LocalOnly exists in the loaded core, but not in the DLL named by this import.
    try:
        load("virtual_plugin.dll")
    except OSError as error:
        if error.winerror != 127:  # ERROR_PROC_NOT_FOUND
            raise
        print("Virtual import rejected: ERROR_PROC_NOT_FOUND")
    else:
        raise RuntimeError("Unexpected fallback to an unrelated DLL's export")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
