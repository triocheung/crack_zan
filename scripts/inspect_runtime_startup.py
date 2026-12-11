"""Observe startup of a designated isolated dictionary copy on Windows."""

import argparse
import ctypes
import subprocess
import time
from ctypes import wintypes
from pathlib import Path


class ModuleEntry(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD), ("module_id", wintypes.DWORD),
        ("process_id", wintypes.DWORD), ("global_use", wintypes.DWORD),
        ("process_use", wintypes.DWORD), ("base", ctypes.c_void_p),
        ("image_size", wintypes.DWORD), ("module", wintypes.HMODULE),
        ("name", wintypes.WCHAR * 256), ("path", wintypes.WCHAR * 260),
    ]


def inspect_modules(pid):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    snapshot = kernel.CreateToolhelp32Snapshot
    snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
    snapshot.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = snapshot(0x18, pid)  # Native and WOW64 modules.
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    entry = ModuleEntry()
    entry.size = ctypes.sizeof(entry)
    first = kernel.Module32FirstW
    following = kernel.Module32NextW
    for function in (first, following):
        function.argtypes = (wintypes.HANDLE, ctypes.POINTER(ModuleEntry))
        function.restype = wintypes.BOOL
    modules = []
    try:
        valid = first(handle, ctypes.byref(entry))
        if not valid:
            raise ctypes.WinError(ctypes.get_last_error())
        while valid:
            modules.append(entry.path)
            valid = following(handle, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(handle)
    return modules


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("isolated_directory", type=Path)
    parser.add_argument("--observe-seconds", type=int, default=30)
    args = parser.parse_args()
    directory = args.isolated_directory.resolve()
    original = Path(__file__).resolve().parents[2]
    if directory == original or not (directory / "ZING2008.DAT").is_file():
        raise ValueError("Use an isolated copy with its own DAT file")
    with subprocess.Popen([str(directory / "zan.exe")], cwd=directory,
                          creationflags=subprocess.CREATE_NO_WINDOW) as child:
        print("Child PID:", child.pid, flush=True)
        try:
            idle = ctypes.WinDLL("user32", use_last_error=True).WaitForInputIdle
            idle.argtypes = (wintypes.HANDLE, wintypes.DWORD)
            idle.restype = wintypes.DWORD
            print("WaitForInputIdle:", hex(idle(child._handle, 10000)), flush=True)
            deadline = time.monotonic() + args.observe_seconds
            while child.poll() is None and time.monotonic() < deadline:
                time.sleep(1)
            if child.poll() is None:
                for module in inspect_modules(child.pid):
                    print("Loaded module:", module)
            else:
                print("Child exit status:", child.returncode)
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=10)
                print("Stopped the isolated child after inspection.")


if __name__ == "__main__":
    main()
