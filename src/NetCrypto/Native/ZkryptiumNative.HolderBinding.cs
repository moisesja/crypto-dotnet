using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace NetCrypto.Native;

internal static partial class ZkryptiumNative
{
    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_holder_binding_secret_gen(Span<byte> holderSecret);

    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_holder_binding_commit(
        ReadOnlySpan<byte> holderSecret, Span<byte> commitment, Span<byte> blindFactor);

    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_holder_binding_sign(
        ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> commitment, nuint commitmentLength,
        ReadOnlySpan<byte> header, nuint headerLength, ReadOnlySpan<byte> messages, nuint messagesLength,
        Span<byte> signature);

    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_holder_binding_verify_signature(
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> holderSecret,
        ReadOnlySpan<byte> blindFactor, ReadOnlySpan<byte> header, nuint headerLength,
        ReadOnlySpan<byte> messages, nuint messagesLength);

    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_holder_binding_proof_gen(
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> holderSecret,
        ReadOnlySpan<byte> blindFactor, ReadOnlySpan<byte> header, nuint headerLength,
        ReadOnlySpan<byte> presentationHeader, nuint presentationHeaderLength,
        ReadOnlySpan<byte> messages, nuint messagesLength, ReadOnlySpan<byte> indices, nuint indicesLength,
        Span<byte> proof, nuint proofCapacity, out nuint proofLength);

    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_holder_binding_proof_verify(
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> proof, nuint proofLength,
        ReadOnlySpan<byte> header, nuint headerLength, ReadOnlySpan<byte> presentationHeader,
        nuint presentationHeaderLength, ReadOnlySpan<byte> messages, nuint messagesLength,
        ReadOnlySpan<byte> indices, nuint indicesLength);

    // Empty fixed-width buffers are rejected before reading. The probe only resolves symbols.
    internal static void ProbeHolderBinding()
    {
        bbs_holder_binding_secret_gen([]);
        bbs_holder_binding_commit([], [], []);
        bbs_holder_binding_sign([], [], 0, [], 0, [], 0, []);
        bbs_holder_binding_verify_signature([], [], [], [], [], 0, [], 0);
        bbs_holder_binding_proof_gen([], [], [], [], [], 0, [], 0, [], 0, [], 0, [], 0, out _);
        bbs_holder_binding_proof_verify([], [], 0, [], 0, [], 0, [], 0, [], 0);
    }
}
