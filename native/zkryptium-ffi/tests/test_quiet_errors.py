"""Check all eighteen BBS exports of a native library in a child with its own stderr."""

import argparse
import ctypes as ct
from pathlib import Path
import subprocess
import sys


def host_release_library():
    names = {
        "darwin": "libzkryptium_ffi.dylib",
        "linux": "libzkryptium_ffi.so",
        "win32": "zkryptium_ffi.dll",
    }
    crate = Path(__file__).resolve().parents[1]
    return crate / "target" / "release" / names[sys.platform]


def exercise_exports(library):
    lib = ct.CDLL(str(library))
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
    invalid_scalar = (ct.c_ubyte * 32)(*[255] * 32)
    check(-1, sk_to_pk, invalid_scalar, derived_pk)
    check(0, sk_to_pk, sk, derived_pk)
    if bytes(derived_pk) != bytes(pk):
        raise AssertionError("bbs_sk_to_pk returned a different public key")

    # Both private encodings use a little-endian u32 count. Zero messages and
    # zero disclosed indices produce a 272-byte proof and exercise every export.
    zero_count = (ct.c_ubyte * 4)()
    items = (zero_count, len(zero_count))
    sig = (ct.c_ubyte * 80)()
    check(-1, sign, sk, pk, *empty, *empty, sig)
    # Two empty messages need two complete length prefixes after the count.
    truncated_items = (ct.c_ubyte * 11)(2)
    check(-1, sign, sk, pk, *empty, truncated_items, len(truncated_items), sig)
    check(-1, sign, invalid_scalar, pk, *empty, *items, sig)
    check(0, sign, sk, pk, *empty, *items, sig)
    check(-1, verify, pk, *empty, zero_count, 3, sig)
    other_header = (ct.c_ubyte * 1)(1)
    check(-1, verify, pk, other_header, len(other_header), *items, sig)
    check(0, verify, pk, *empty, *items, sig)

    proof = (ct.c_ubyte * 273)()
    proof_len = size()
    common = (pk, sig, *empty, *empty, *items, *items)
    undecodable_sig = (ct.c_ubyte * 80)()
    check(-1, prove, pk, undecodable_sig, *empty, *empty, *items, *items,
          proof, len(proof), ct.byref(proof_len))
    check(-1, prove, *common, proof, 271, ct.byref(proof_len))
    check(0, prove, *common, proof, len(proof), ct.byref(proof_len))
    if proof_len.value != 272:
        raise AssertionError(f"unexpected proof length: {proof_len.value}")
    check(-1, verify_proof, pk, *empty, *empty, *empty, *items, *items)
    check(-1, verify_proof, pk, proof, 272, *empty, other_header, len(other_header),
          *items, *items)
    for length, expected in [(272, 0), (240, -1), (271, -1), (273, -1)]:
        check(expected, verify_proof, pk, proof, length, *empty, *empty, *items, *items)

    holder_secret_gen = export("bbs_holder_binding_secret_gen", byte_ptr)
    commit = export("bbs_holder_binding_commit", byte_ptr, byte_ptr, byte_ptr)
    blind_sign = export("bbs_holder_binding_sign", byte_ptr, byte_ptr, size, byte_ptr,
                        size, byte_ptr, size, byte_ptr)
    blind_verify = export("bbs_holder_binding_verify_signature", byte_ptr, byte_ptr,
                          byte_ptr, byte_ptr, byte_ptr, size, byte_ptr, size)
    blind_prove = export("bbs_holder_binding_proof_gen", byte_ptr, byte_ptr, byte_ptr,
                         byte_ptr, byte_ptr, size, byte_ptr, size, byte_ptr, size,
                         byte_ptr, size, byte_ptr, size, ct.POINTER(size))
    blind_verify_proof = export("bbs_holder_binding_proof_verify", byte_ptr, byte_ptr,
                                size, byte_ptr, size, byte_ptr, size, byte_ptr, size,
                                byte_ptr, size)

    holder = (ct.c_ubyte * 32)()
    blind = (ct.c_ubyte * 32)()
    commitment = (ct.c_ubyte * 144)()
    check(-1, holder_secret_gen, None)
    check(0, holder_secret_gen, holder)
    check(-1, commit, None, commitment, blind)
    check(-1, commit, holder, commitment, None)
    check(-2, blind_sign, sk, commitment, len(commitment), *empty, *items, sig)
    check(0, commit, holder, commitment, blind)
    check(-3, blind_sign, invalid_scalar, commitment, len(commitment), *empty, *items, sig)
    check(-3, blind_sign, (ct.c_ubyte * 32)(), commitment, len(commitment), *empty, *items, sig)
    check(-1, blind_sign, sk, commitment, len(commitment) - 1, *empty, *items, sig)
    check(-1, blind_sign, sk, commitment, len(commitment), *empty, *empty, sig)
    check(0, blind_sign, sk, commitment, len(commitment), *empty, *items, sig)

    check(-1, blind_verify, pk, sig, holder, invalid_scalar, *empty, *items)
    check(-1, blind_verify, pk, sig, holder, blind, *empty, zero_count, 3)
    check(0, blind_verify, pk, sig, holder, blind, *empty, *items)

    holder_proof = (ct.c_ubyte * 344)()
    common = (pk, sig, holder, blind, *empty, *empty, *items, *items)
    check(-1, blind_prove, *common, holder_proof, len(holder_proof), None)
    check(-1, blind_prove, *common, holder_proof, len(holder_proof) - 1, ct.byref(proof_len))
    check(0, blind_prove, *common, holder_proof, len(holder_proof), ct.byref(proof_len))
    if proof_len.value != len(holder_proof):
        raise AssertionError(f"unexpected holder proof length: {proof_len.value}")

    check(-1, blind_verify_proof, pk, holder_proof, len(holder_proof) - 1,
          *empty, *empty, *items, *items)
    check(-1, blind_verify_proof, pk, holder_proof, len(holder_proof),
          *empty, other_header, len(other_header), *items, *items)
    check(0, blind_verify_proof, pk, holder_proof, len(holder_proof),
          *empty, *empty, *items, *items)

    exercise_pseudonyms(export, check, sk, pk, holder, items)


def exercise_pseudonyms(export, check, sk, pk, holder, items):
    byte = ct.c_ubyte
    ptr = ct.POINTER(byte)
    size = ct.c_size_t
    span = (ptr, size)
    generate = export("bbs_nym_secret_gen", ptr)
    commit = export("bbs_nym_commit", byte, ptr, ptr, ptr, size, ptr)
    sign = export("bbs_nym_sign", byte, ptr, *span, ptr, *span, *span, ptr)
    finalize = export("bbs_nym_finalize", byte, ptr, ptr, ptr, ptr, ptr, ptr, *span, *span, ptr)
    prove = export("bbs_nym_proof_gen", byte, ptr, ptr, ptr, ptr, ptr,
                   *span, *span, *span, *span, *span, *span, ct.POINTER(size), ptr)
    verify = export("bbs_nym_proof_verify", byte, ptr, *span, ptr, *span, *span, *span, *span, *span)

    def unchanged(*outputs):
        if any(any(bytes(output)) for output in outputs):
            raise AssertionError("a refused pseudonym operation modified an output")

    empty = (None, 0)
    zero = (byte * 32)()
    entropy = (byte * 32)()
    check(-1, generate, None)
    check(0, generate, entropy)
    # Fixed contributions 1 and r-1 sum to zero. Both satisfy the input rules.
    prover = (byte * 32).from_buffer_copy((1).to_bytes(32, "big"))
    minus_one = (byte * 32).from_buffer_copy(bytes.fromhex(
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000"))
    context = (byte * (1024 * 1024 + 1))(1)
    for profile, secret in [(0, None), (1, holder)]:
        # Allocate full buffers even when advertising a smaller capacity.
        commitment = (byte * (144 + 32 * profile))()
        blind = (byte * 32)()
        check(-1, commit, profile, prover, secret, commitment, len(commitment) - 1, blind)
        unchanged(commitment, blind)
        check(0, commit, profile, prover, secret, commitment, len(commitment), blind)
        sig = (byte * 80)()
        tail = (*empty, *items, sig)
        check(-1, sign, profile, sk, commitment, len(commitment) - 1, entropy, *tail)
        # Same well-formed commitment, wrong profile.
        check(-1, sign, 1 - profile, sk, commitment, len(commitment), entropy, *tail)
        altered = type(commitment).from_buffer_copy(commitment)
        altered[-1] ^= 1
        check(-2, sign, profile, sk, altered, len(altered), entropy, *tail)
        check(-3, sign, profile, zero, commitment, len(commitment), entropy, *tail)
        check(-4, sign, profile, sk, commitment, len(commitment), zero, *tail)
        unchanged(sig)
        final = (byte * 32)()
        receipt = (profile, pk, sig, prover, secret, blind)
        check(0, sign, profile, sk, commitment, len(commitment), minus_one, *tail)
        check(-1, finalize, *receipt, minus_one, *empty, *items, final)
        unchanged(final)
        check(0, sign, profile, sk, commitment, len(commitment), entropy, *tail)
        check(0, finalize, *receipt, entropy, *empty, *items, final)

        proof = (byte * (344 + 32 * profile))()
        written = size()
        nym = (byte * 48)()
        common = (profile, pk, sig, final, secret, blind, context)
        inputs = (*empty, *empty, *items, *items)
        for length, capacity in [(0, len(proof)), (len(context), len(proof)), (1, len(proof) - 1)]:
            check(-1, prove, *common, length, *inputs, proof, capacity, ct.byref(written), nym)
            unchanged(proof, written, nym)
        for length in [1, len(context) - 1]:
            check(0, prove, *common, length, *inputs, proof, len(proof), ct.byref(written), nym)
            if written.value != len(proof):
                raise AssertionError(f"unexpected pseudonym proof length: {written.value}")
            check(-1, verify, profile, pk, proof, written.value, nym, context, 0, *inputs)
            check(0, verify, profile, pk, proof, written.value, nym, context, length, *inputs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path, nargs="?", default=host_release_library())
    parser.add_argument("--exercise", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    library = args.library.resolve(strict=True)
    if args.exercise:
        try:
            exercise_exports(library)
        except AssertionError as error:
            # Keep assertion diagnostics distinct from the native error stream.
            print(error)
            return 1
        return 0

    child = subprocess.run(
        [sys.executable, __file__, "--exercise", str(library)],
        capture_output=True, timeout=60,
    )
    if child.stderr or child.returncode:
        raise AssertionError(
            f"native check exited {child.returncode}\n"
            f"return-code assertions: {child.stdout.decode(errors='replace')}\n"
            f"native stderr: {child.stderr!r}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
