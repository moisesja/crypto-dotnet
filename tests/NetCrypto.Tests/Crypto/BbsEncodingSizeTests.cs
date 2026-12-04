using FluentAssertions;
using NetCrypto.Native;

namespace NetCrypto.Tests.Crypto;

public class BbsEncodingSizeTests
{
    [Fact]
    public void LargestSupportedEncodedSizeIsPreserved()
    {
        ZkryptiumNative.GetEncodedSize(Array.MaxLength, "messages").Should().Be(Array.MaxLength);
    }

    [Theory]
    [InlineData("messages", 1L)]
    [InlineData("revealedMessages", 1L)]
    [InlineData("revealedIndices", 1L)]
    [InlineData("revealedMessages", (long)int.MaxValue)]
    public void OversizedEncodingNamesTheSuppliedPublicParameter(string paramName, long excess)
    {
        var size = Array.MaxLength + excess;

        Action checkSize = () => ZkryptiumNative.GetEncodedSize(size, paramName);

        checkSize.Should().ThrowExactly<ArgumentException>().WithParameterName(paramName);
    }
}
