using Npgsql;
using SentinelOps.ServiceDefaults;
using Xunit;

namespace SentinelOps.Smoke.Tests;

public sealed class PostgresConnectionStringParserTests
{
    [Fact]
    public void ConvertsNeonPostgresUriWithSslAndChannelBinding()
    {
        const string uri = "postgresql://demo_user:s3cr%40t!@ep-cool-host.eu-central-1.aws.neon.tech/neondb?channel_binding=require&sslmode=require";

        var npgsql = PostgresConnectionStringParser.ToNpgsqlConnectionString(uri, defaultTimeoutSeconds: 10);
        var builder = new NpgsqlConnectionStringBuilder(npgsql);

        Assert.Equal("ep-cool-host.eu-central-1.aws.neon.tech", builder.Host);
        Assert.Equal(5432, builder.Port);
        Assert.Equal("neondb", builder.Database);
        Assert.Equal("demo_user", builder.Username);
        Assert.Equal("s3cr@t!", builder.Password);
        Assert.Equal(SslMode.Require, builder.SslMode);
        Assert.Equal(ChannelBinding.Require, builder.ChannelBinding);
        Assert.Equal(10, builder.Timeout);
    }

    [Fact]
    public void SupportsPostgresSchemeAndExplicitPort()
    {
        const string uri = "postgres://app:pw@db.example.com:6432/sentinelops?sslmode=verify-full&connect_timeout=5";

        var npgsql = PostgresConnectionStringParser.ToNpgsqlConnectionString(uri);
        var builder = new NpgsqlConnectionStringBuilder(npgsql);

        Assert.Equal("db.example.com", builder.Host);
        Assert.Equal(6432, builder.Port);
        Assert.Equal("sentinelops", builder.Database);
        Assert.Equal(SslMode.VerifyFull, builder.SslMode);
        Assert.Equal(5, builder.Timeout);
    }

    [Fact]
    public void PassesThroughAdoNetConnectionString()
    {
        const string raw = "Host=localhost;Port=5432;Database=test;Username=u;Password=p";

        var npgsql = PostgresConnectionStringParser.ToNpgsqlConnectionString(raw, defaultTimeoutSeconds: 7);
        var builder = new NpgsqlConnectionStringBuilder(npgsql);

        Assert.Equal("localhost", builder.Host);
        Assert.Equal("test", builder.Database);
        Assert.Equal(7, builder.Timeout);
    }

    [Fact]
    public void RedactsPasswordsFromErrors()
    {
        const string raw = "postgresql://alice:TopSecret123@db.example.com/app?sslmode=require";
        var ex = new InvalidOperationException("Failed connecting to postgresql://alice:TopSecret123@db.example.com/app with Password=TopSecret123;leak");

        var redacted = PostgresConnectionStringParser.RedactError(ex, raw);

        Assert.DoesNotContain("TopSecret123", redacted, StringComparison.Ordinal);
        Assert.Contains("postgresql://***:***@db.example.com/app", redacted, StringComparison.Ordinal);
        Assert.Contains("Password=***", redacted, StringComparison.Ordinal);
    }
}
