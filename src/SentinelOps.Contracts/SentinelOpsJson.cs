using System.Text.Json;
using System.Text.Json.Serialization;

namespace SentinelOps.Contracts;

/// <summary>
/// Shared versioned JSON serialization options and deterministic canonical JSON formatter
/// (lexicographically sorted object keys, invariant formatting) for hashing and signing.
/// </summary>
public static class SentinelOpsJson
{
    public static JsonSerializerOptions DefaultOptions { get; } = CreateDefaultOptions();

    public static JsonSerializerOptions CanonicalOptions { get; } = CreateCanonicalOptions();

    private static JsonSerializerOptions CreateDefaultOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            WriteIndented = false
        };
        return options;
    }

    private static JsonSerializerOptions CreateCanonicalOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            WriteIndented = false
        };
        return options;
    }

    /// <summary>
    /// Serializes a value into deterministic canonical JSON with object keys sorted using
    /// <see cref="StringComparer.Ordinal"/> at every nesting level.
    /// </summary>
    public static string SerializeCanonical<T>(T value)
    {
        var element = JsonSerializer.SerializeToElement(value, CanonicalOptions);
        return Canonicalize(element);
    }

    /// <summary>
    /// Canonicalizes an arbitrary JSON string by recursively sorting object properties using
    /// <see cref="StringComparer.Ordinal"/>. Throws <see cref="JsonException"/> for invalid JSON.
    /// </summary>
    public static string CanonicalizeJson(string json)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(json);
        using var document = JsonDocument.Parse(json);
        return Canonicalize(document.RootElement);
    }

    /// <summary>
    /// Canonicalizes a <see cref="JsonElement"/> by recursively sorting object properties using
    /// <see cref="StringComparer.Ordinal"/>.
    /// </summary>
    public static string Canonicalize(JsonElement element)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = false }))
        {
            WriteCanonicalElement(writer, element);
        }

        return System.Text.Encoding.UTF8.GetString(stream.ToArray());
    }

    private static void WriteCanonicalElement(Utf8JsonWriter writer, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var property in element.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(property.Name);
                    WriteCanonicalElement(writer, property.Value);
                }
                writer.WriteEndObject();
                break;

            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    WriteCanonicalElement(writer, item);
                }
                writer.WriteEndArray();
                break;

            default:
                element.WriteTo(writer);
                break;
        }
    }
}
