"""Check the C exports of the host release build in a child with its own stderr."""

import ctypes as ct
from pathlib import Path
import subprocess
import sys
import unittest


def exercise_exports():
    names = {
        "darwin": "libzkryptium_ffi.dylib",
        "linux": "libzkryptium_ffi.so",
        "win32": "zkryptium_ffi.dll",
    }
    crate = Path(__file__).resolve().parents[1]
    lib = ct.CDLL(str(crate / "target" / "release" / names[sys.platform]))
    byte_ptr = ct.POINTER(ct.c_ubyte)
    size = ct.c_size_t

    def export(name, *types):
        f = getattr(lib, name)
        f.argtypes = types
        f.restype = ct.c_int32
        return f

    keygen = export("bbs_keygen", byte_ptr, size, byte_ptr, size, byte_ptr, byte_ptr)
    sk_to_pk = export("bbs_sk_to_pk", byte_ptr, byte_ptr)
    sign = export("bbs_sign", byte_ptr, byte_ptr, byte_ptr, size, byte_ptr, size, byte_ptr)
    verify = export("bbs_verify", byte_ptr, byte_ptr, size, byte_ptr, size, byte_ptr)
    prove = export("bbs_proof_gen", byte_ptr, byte_ptr, byte_ptr, size, byte_ptr, size,
                   byte_ptr, size, byte_ptr, size, byte_ptr, size, ct.POINTER(size))
    verify_proof = export("bbs_proof_verify", byte_ptr, byte_ptr, size, byte_ptr, size,
                          byte_ptr, size, byte_ptr, size, byte_ptr, size)

    def check(expected, function, *args):
        result = function(*args)
        if result != expected:
            raise AssertionError(f"{function.__name__}: expected {expected}, got {result}")

    ikm = (ct.c_ubyte * 32)(*range(32))
    sk = (ct.c_ubyte * 32)()
    pk = (ct.c_ubyte * 96)()
    derived_pk = (ct.c_ubyte * 96)()
    empty = (None, 0)
    check(-1, keygen, *empty, *empty, sk, pk)
    check(-1, keygen, ikm, 31, *empty, sk, pk)
    check(0, keygen, ikm, len(ikm), *empty, sk, pk)
    check(-1, sk_to_pk, None, derived_pk)
    check(0, sk_to_pk, sk, derived_pk)
    if bytes(derived_pk) != bytes(pk):
        raise AssertionError("bbs_sk_to_pk returned a different public key")

    # Both private encodings use a little-endian u32 count. Zero messages and
    # zero disclosed indices produce a 272-byte proof and exercise every export.
    zero_count = (ct.c_ubyte * 4)()
    items = (zero_count, len(zero_count))
    sig = (ct.c_ubyte * 80)()
    check(-1, sign, sk, pk, *empty, *empty, sig)
    check(0, sign, sk, pk, *empty, *items, sig)
    check(-1, verify, pk, *empty, zero_count, 3, sig)
    check(0, verify, pk, *empty, *items, sig)

    proof = (ct.c_ubyte * 273)()
    proof_len = size()
    common = (pk, sig, *empty, *empty, *items, *items)
    check(-1, prove, *common, proof, 271, ct.byref(proof_len))
    check(0, prove, *common, proof, len(proof), ct.byref(proof_len))
    if proof_len.value != 272:
        raise AssertionError(f"unexpected proof length: {proof_len.value}")
    for length, expected in [(272, 0), (271, -1), (273, -1)]:
        check(expected, verify_proof, pk, proof, length, *empty, *empty, *items, *items)


class QuietErrors(unittest.TestCase):
    def test_release_library(self):
        child = subprocess.run(
            [sys.executable, __file__, "--exercise"],
            capture_output=True, timeout=60,
        )
        self.assertEqual(child.returncode, 0, child.stderr.decode(errors="replace"))
        self.assertEqual(child.stderr, b"")


if __name__ == "__main__":
    if sys.argv[1:] == ["--exercise"]:
        exercise_exports()
    else:
        unittest.main()
