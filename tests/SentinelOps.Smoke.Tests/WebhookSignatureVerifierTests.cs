using SentinelOps.ServiceDefaults;
using Xunit;

namespace SentinelOps.Smoke.Tests;

public sealed class WebhookSignatureVerifierTests
{
    [Fact]
    public void ReturnsTrueForExactMatch()
    {
        Assert.True(WebhookSignatureVerifier.VerifyConstantTime("super-secret-value", "super-secret-value"));
    }

    [Theory]
    [InlineData("super-secret-value", "super-secret-valuE")]
    [InlineData("super-secret-value", "short")]
    [InlineData("super-secret-value", "")]
    [InlineData("super-secret-value", null)]
    [InlineData("", "super-secret-value")]
    [InlineData(null, "super-secret-value")]
    public void ReturnsFalseForMismatchOrEmpty(string? expected, string? provided)
    {
        Assert.False(WebhookSignatureVerifier.VerifyConstantTime(expected, provided));
    }
}
