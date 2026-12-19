#!/usr/bin/env python3
"""Assemble translated vs_3_0 text with the real D3DAssemble.

Feeds every assets/vsdump/*.vs to D3DAssemble (d3dcompiler_47.dll) without
creating a device or running the game. The dumps are the translator's output,
so this catches opcode/mask syntax the assembler rejects.

usage: python tools/scripts/vs_assemble.py [--dump-dir DIR]

exit: 0 all files assemble, 1 any failure.
"""
import argparse
import ctypes
import pathlib
import sys


class Blob:
    def __init__(self, ptr):
        self.ptr = ptr

    def _vt(self, index, restype, *argtypes):
        vtable = ctypes.cast(self.ptr, ctypes.POINTER(ctypes.c_void_p))[0]
        proc = ctypes.cast(vtable, ctypes.POINTER(ctypes.c_void_p))[index]
        return ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(proc)

    def data(self):
        ptr = self._vt(3, ctypes.c_void_p)(self.ptr)
        size = self._vt(4, ctypes.c_size_t)(self.ptr)
        return ctypes.string_at(ptr, size)

    def release(self):
        self._vt(2, ctypes.c_ulong)(self.ptr)


def main():
    root = pathlib.Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dump-dir", default=str(root / "assets/vsdump"))
    args = parser.parse_args()

    dumps = sorted(pathlib.Path(args.dump_dir).glob("*.vs"))
    if not dumps:
        print("error: no .vs dumps", file=sys.stderr)
        return 2

    dll = ctypes.WinDLL("d3dcompiler_47.dll")
    fn = dll.D3DAssemble
    fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p,
                   ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint,
                   ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p)]
    fn.restype = ctypes.c_long

    failures = 0
    for dump in dumps:
        source = dump.read_bytes()
        buf = ctypes.create_string_buffer(source)
        code = ctypes.c_void_p()
        errors = ctypes.c_void_p()
        hr = fn(buf, len(source), str(dump).encode(), None, None, 0,
                ctypes.byref(code), ctypes.byref(errors)) & 0xFFFFFFFF
        if errors:
            message = Blob(errors).data().split(b"\x00")[0].decode(errors="replace")
            Blob(errors).release()
        else:
            message = ""
        if code:
            Blob(code).release()
        if hr != 0:
            failures += 1
            print(f"FAIL {dump.name}: hr={hr:08X} {message.strip()}")
    print(f"{len(dumps) - failures}/{len(dumps)} shaders assemble")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
