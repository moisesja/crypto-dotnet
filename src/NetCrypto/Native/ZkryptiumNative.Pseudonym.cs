using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace NetCrypto.Native;

internal static partial class ZkryptiumNative
{
    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_nym_secret_gen(Span<byte> secret);

    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_nym_commit(byte profile, ReadOnlySpan<byte> proverNym,
        ReadOnlySpan<byte> holderSecret, Span<byte> commitment, nuint commitmentCapacity, Span<byte> blindFactor);

    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_nym_sign(byte profile, ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> commitment, nuint commitmentLength, ReadOnlySpan<byte> signerEntropy,
        ReadOnlySpan<byte> header, nuint headerLength, ReadOnlySpan<byte> messages, nuint messagesLength,
        Span<byte> signature);

    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_nym_finalize(byte profile, ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> proverNym, ReadOnlySpan<byte> holderSecret,
        ReadOnlySpan<byte> blindFactor, ReadOnlySpan<byte> signerEntropy, ReadOnlySpan<byte> header,
        nuint headerLength, ReadOnlySpan<byte> messages, nuint messagesLength, Span<byte> finalizedNym);

    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_nym_proof_gen(byte profile, ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> finalizedNym, ReadOnlySpan<byte> holderSecret,
        ReadOnlySpan<byte> blindFactor, ReadOnlySpan<byte> context, nuint contextLength,
        ReadOnlySpan<byte> header, nuint headerLength, ReadOnlySpan<byte> presentationHeader,
        nuint presentationHeaderLength, ReadOnlySpan<byte> messages, nuint messagesLength,
        ReadOnlySpan<byte> indices, nuint indicesLength, Span<byte> proof, nuint proofCapacity,
        out nuint proofLength, Span<byte> pseudonym);

    [LibraryImport(LibName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int bbs_nym_proof_verify(byte profile, ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> proof, nuint proofLength, ReadOnlySpan<byte> pseudonym,
        ReadOnlySpan<byte> context, nuint contextLength, ReadOnlySpan<byte> header, nuint headerLength,
        ReadOnlySpan<byte> presentationHeader, nuint presentationHeaderLength, ReadOnlySpan<byte> messages,
        nuint messagesLength, ReadOnlySpan<byte> indices, nuint indicesLength);

    // Empty output or input slots are refused without reading fixed-width buffers.
    internal static void ProbePseudonym()
    {
        bbs_nym_secret_gen([]);
        bbs_nym_commit(0, [], [], [], 0, []);
        bbs_nym_sign(0, [], [], 0, [], [], 0, [], 0, []);
        bbs_nym_finalize(0, [], [], [], [], [], [], [], 0, [], 0, []);
        bbs_nym_proof_gen(0, [], [], [], [], [], [], 0, [], 0, [], 0, [], 0, [], 0, [], 0, out _, []);
        bbs_nym_proof_verify(0, [], [], 0, [], [], 0, [], 0, [], 0, [], 0, [], 0);
    }
}
