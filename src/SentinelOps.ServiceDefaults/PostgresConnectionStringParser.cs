using System.Net;
using System.Text.RegularExpressions;
using Npgsql;

namespace SentinelOps.ServiceDefaults;

/// <summary>
/// Converts PostgreSQL connection URIs (e.g. Neon's <c>postgresql://user:pass@host/db?sslmode=require&amp;channel_binding=require</c>)
/// into normalized Npgsql ADO.NET connection strings and provides safe error redaction.
/// </summary>
public static partial class PostgresConnectionStringParser
{
    private const int DefaultPostgresPort = 5432;

    public static string ToNpgsqlConnectionString(string rawConnectionString, int defaultTimeoutSeconds = 8)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawConnectionString);

        var trimmed = rawConnectionString.Trim();
        if (!trimmed.StartsWith("postgres://", StringComparison.OrdinalIgnoreCase) &&
            !trimmed.StartsWith("postgresql://", StringComparison.OrdinalIgnoreCase))
        {
            var existing = new NpgsqlConnectionStringBuilder(trimmed);
            if (!trimmed.Contains("Timeout", StringComparison.OrdinalIgnoreCase))
            {
                existing.Timeout = defaultTimeoutSeconds;
            }

            return existing.ConnectionString;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            throw new FormatException("Invalid PostgreSQL connection URI format.");
        }

        var builder = new NpgsqlConnectionStringBuilder
        {
            Host = uri.Host,
            Port = uri.IsDefaultPort || uri.Port <= 0 ? DefaultPostgresPort : uri.Port,
            Timeout = defaultTimeoutSeconds
        };

        var database = uri.AbsolutePath.TrimStart('/');
        if (!string.IsNullOrWhiteSpace(database))
        {
            builder.Database = Uri.UnescapeDataString(database);
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            var separatorIndex = uri.UserInfo.IndexOf(':');
            if (separatorIndex >= 0)
            {
                builder.Username = Uri.UnescapeDataString(uri.UserInfo[..separatorIndex]);
                builder.Password = Uri.UnescapeDataString(uri.UserInfo[(separatorIndex + 1)..]);
            }
            else
            {
                builder.Username = Uri.UnescapeDataString(uri.UserInfo);
            }
        }

        ApplyQueryParameters(uri.Query, builder);
        return builder.ConnectionString;
    }

    public static string RedactError(Exception exception, string? rawConnectionString = null)
    {
        ArgumentNullException.ThrowIfNull(exception);

        var message = exception.Message;
        if (exception.InnerException is not null &&
            !string.IsNullOrWhiteSpace(exception.InnerException.Message) &&
            !message.Contains(exception.InnerException.Message, StringComparison.Ordinal))
        {
            message = $"{message} ({exception.InnerException.Message})";
        }

        message = PostgresUriCredentialsRegex().Replace(message, "$1***:***@");
        message = KeyValuePasswordRegex().Replace(message, "$1***");

        if (!string.IsNullOrWhiteSpace(rawConnectionString))
        {
            try
            {
                var parsed = new NpgsqlConnectionStringBuilder(ToNpgsqlConnectionString(rawConnectionString));
                if (!string.IsNullOrEmpty(parsed.Password))
                {
                    message = message.Replace(parsed.Password, "***", StringComparison.Ordinal);
                }
            }
            catch
            {
                // Ignore parsing failures while redacting errors.
            }
        }

        return message;
    }

    private static void ApplyQueryParameters(string query, NpgsqlConnectionStringBuilder builder)
    {
        if (string.IsNullOrEmpty(query))
        {
            return;
        }

        var span = query.AsSpan();
        if (span[0] == '?')
        {
            span = span[1..];
        }

        foreach (var part in span.ToString().Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var kvp = part.Split('=', 2);
            var key = WebUtility.UrlDecode(kvp[0]).Trim().ToLowerInvariant();
            var value = kvp.Length > 1 ? WebUtility.UrlDecode(kvp[1]).Trim() : string.Empty;

            switch (key)
            {
                case "sslmode":
                    builder.SslMode = ParseSslMode(value);
                    break;
                case "channel_binding":
                    builder.ChannelBinding = ParseChannelBinding(value);
                    break;
                case "application_name":
                    builder.ApplicationName = value;
                    break;
                case "connect_timeout":
                    if (int.TryParse(value, out var timeout) && timeout > 0)
                    {
                        builder.Timeout = timeout;
                    }
                    break;
                case "sslrootcert":
                    if (!string.IsNullOrEmpty(value))
                    {
                        builder.RootCertificate = value;
                    }
                    break;
                default:
                    // Ignore unknown URI options (e.g., libpq-only hints) so Npgsql does not reject them.
                    break;
            }
        }
    }

    private static SslMode ParseSslMode(string value) => value.ToLowerInvariant() switch
    {
        "disable" => SslMode.Disable,
        "allow" => SslMode.Allow,
        "prefer" => SslMode.Prefer,
        "require" => SslMode.Require,
        "verify-ca" or "verifyca" => SslMode.VerifyCA,
        "verify-full" or "verifyfull" => SslMode.VerifyFull,
        _ => throw new FormatException($"Unsupported PostgreSQL sslmode value: '{value}'.")
    };

    private static ChannelBinding ParseChannelBinding(string value) => value.ToLowerInvariant() switch
    {
        "disable" => ChannelBinding.Disable,
        "prefer" => ChannelBinding.Prefer,
        "require" => ChannelBinding.Require,
        _ => throw new FormatException($"Unsupported PostgreSQL channel_binding value: '{value}'.")
    };

    [GeneratedRegex(@"(postgres(?:ql)?://)[^/\s@]+@", RegexOptions.IgnoreCase)]
    private static partial Regex PostgresUriCredentialsRegex();

    [GeneratedRegex(@"((?:password|pwd)\s*=\s*)[^;,\s]+", RegexOptions.IgnoreCase)]
    private static partial Regex KeyValuePasswordRegex();
}
