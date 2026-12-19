#!/usr/bin/env python3
"""Validate translated pixel shaders against the real HLSL compiler.

Runs build/ps_check.exe (xps::translate) on every 240-byte
D3DPIXELSHADERDEF dump and feeds the generated HLSL to
D3DCompile(d3dcompiler_47.dll) as ps_3_0. No game process is involved.

usage: python tools/scripts/ps_validate.py [--dump-dir DIR] [--checker EXE]

exit: 0 all shaders translate + compile, 1 any failure, 2 harness missing.
"""
import argparse
import ctypes
import ctypes.wintypes as wt
import pathlib
import subprocess
import sys

D3DCOMPILE_OPTIMIZATION_LEVEL3 = 1 << 15
SHADER_PS3 = b"ps_3_0"


def load_d3dcompile():
    dll = ctypes.WinDLL("d3dcompiler_47.dll")
    fn = dll.D3DCompile
    fn.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p,
        ctypes.c_uint, ctypes.c_uint, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    fn.restype = ctypes.c_long
    return dll, fn


class Blob:
    def __init__(self, ptr):
        self.ptr = ptr

    def _vt(self, index, restype, *argtypes):
        vtable = ctypes.cast(self.ptr, ctypes.POINTER(ctypes.c_void_p))[0]
        proc = ctypes.cast(vtable, ctypes.POINTER(ctypes.c_void_p))[index]
        fn = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(proc)
        return fn

    def size(self):
        return self._vt(4, ctypes.c_size_t)(self.ptr)

    def data(self):
        ptr = self._vt(3, ctypes.c_void_p)(self.ptr)
        return ctypes.string_at(ptr, self.size())

    def release(self):
        self._vt(2, ctypes.c_ulong)(self.ptr)


def compile_ps(fn, source):
    src = ctypes.create_string_buffer(source)
    code = ctypes.c_void_p()
    errors = ctypes.c_void_p()
    hr = fn(src, len(source), b"dump.hlsl", None, None, b"ps_main", SHADER_PS3,
            D3DCOMPILE_OPTIMIZATION_LEVEL3, 0, ctypes.byref(code),
            ctypes.byref(errors))
    message = b""
    if errors:
        message = Blob(errors).data().split(b"\x00")[0]
        Blob(errors).release()
    if code:
        Blob(code).release()
    return hr & 0xFFFFFFFF, message


def main():
    root = pathlib.Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dump-dir", default=str(root / "assets/logs/psdump"))
    parser.add_argument("--checker", default=str(root / "build/ps_check.exe"))
    args = parser.parse_args()

    checker = pathlib.Path(args.checker)
    if not checker.exists():
        print(f"error: translation harness not found: {checker}", file=sys.stderr)
        return 2
    dumps = sorted(pathlib.Path(args.dump_dir).glob("*.bin"))
    if not dumps:
        print("error: no .bin dumps", file=sys.stderr)
        return 2

    dll, fn = load_d3dcompile()
    failures = 0
    for dump in dumps:
        run = subprocess.run([str(checker), str(dump)], capture_output=True)
        if run.returncode != 0:
            failures += 1
            print(f"FAIL translate {dump.name}: {run.stderr.decode(errors='replace').strip()}")
            continue
        source = run.stdout
        hr, message = compile_ps(fn, source)
        if hr != 0:
            failures += 1
            print(f"FAIL compile {dump.name}: hr={hr:08X} {message.decode(errors='replace')}")
    print(f"{len(dumps) - failures}/{len(dumps)} shaders translate + compile")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
