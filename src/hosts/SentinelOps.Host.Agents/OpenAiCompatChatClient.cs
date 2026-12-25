using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.AI;
using SentinelOps.Policy;

namespace SentinelOps.Host.Agents;

/// <summary>
/// Lightweight OpenAI-compatible <see cref="IChatClient"/> tuned for Cloudflare Workers AI
/// (<c>OPENAI_BASE_URL</c> + <c>OPENAI_MODEL</c> + <c>OPENAI_API_KEY</c>) with a generous
/// <c>max_tokens</c> budget to accommodate reasoning tokens without truncating final answers.
/// </summary>
public sealed class OpenAiCompatChatClient : IChatClient
{
    public const string HttpClientName = "openai-compat";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly AgentsHostOptions _options;
    private readonly ChatClientMetadata _metadata;

    public OpenAiCompatChatClient(IHttpClientFactory httpClientFactory, AgentsHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(httpClientFactory);
        ArgumentNullException.ThrowIfNull(options);
        _httpClientFactory = httpClientFactory;
        _options = options;
        _metadata = new ChatClientMetadata(
            providerName: "cloudflare-workers-ai-openai-compat",
            providerUri: Uri.TryCreate(options.OpenAiBaseUrl, UriKind.Absolute, out var uri) ? uri : null,
            defaultModelId: options.OpenAiModel);
    }

    public async Task<ChatResponse> GetResponseAsync(
        IEnumerable<ChatMessage> messages,
        ChatOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(messages);

        if (!_options.IsLlmConfigured)
        {
            throw new InvalidOperationException("OPENAI_API_KEY, OPENAI_BASE_URL, and OPENAI_MODEL must be configured.");
        }

        var msgArray = new JsonArray();
        if (!string.IsNullOrWhiteSpace(options?.Instructions))
        {
            msgArray.Add(new JsonObject
            {
                ["role"] = "system",
                ["content"] = options.Instructions
            });
        }

        foreach (var msg in messages)
        {
            var role = msg.Role == ChatRole.System ? "system"
                : msg.Role == ChatRole.Assistant ? "assistant"
                : "user";

            var text = msg.Text ?? string.Empty;
            if (text.Length == 0 && msg.Contents.Count > 0)
            {
                text = string.Join("\n", msg.Contents.OfType<TextContent>().Select(c => c.Text));
            }

            msgArray.Add(new JsonObject
            {
                ["role"] = role,
                ["content"] = text
            });
        }

        var model = !string.IsNullOrWhiteSpace(options?.ModelId) ? options.ModelId : _options.OpenAiModel;
        // Reserve a generous max_tokens budget for reasoning-capable models (e.g. Gemma 4 26B A4B).
        var maxTokens = Math.Max(options?.MaxOutputTokens ?? 0, _options.OpenAiMaxTokens);

        var body = new JsonObject
        {
            ["model"] = model,
            ["messages"] = msgArray,
            ["max_tokens"] = maxTokens
        };

        if (options?.Temperature is { } temp)
        {
            body["temperature"] = temp;
        }

        var client = _httpClientFactory.CreateClient(HttpClientName);
        var endpoint = $"{_options.OpenAiBaseUrl}/chat/completions";
        using var req = new HttpRequestMessage(HttpMethod.Post, endpoint);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _options.OpenAiApiKey);
        req.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");

        using var resp = await client.SendAsync(req, cancellationToken).ConfigureAwait(false);
        var raw = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var safe = SecretScrubber.Scrub(raw.Length > 512 ? raw[..512] : raw);
            throw new HttpRequestException($"LLM endpoint returned HTTP {(int)resp.StatusCode}: {safe}", null, resp.StatusCode);
        }

        using var doc = JsonDocument.Parse(raw);
        var root = doc.RootElement;
        var textOut = string.Empty;

        if (root.TryGetProperty("choices", out var choices) &&
            choices.ValueKind == JsonValueKind.Array &&
            choices.GetArrayLength() > 0)
        {
            var first = choices[0];
            if (first.TryGetProperty("message", out var messageObj) && messageObj.ValueKind == JsonValueKind.Object)
            {
                if (messageObj.TryGetProperty("content", out var contentProp) && contentProp.ValueKind == JsonValueKind.String)
                {
                    textOut = contentProp.GetString() ?? string.Empty;
                }
                else if (messageObj.TryGetProperty("reasoning_content", out var reasoningProp) && reasoningProp.ValueKind == JsonValueKind.String)
                {
                    textOut = reasoningProp.GetString() ?? string.Empty;
                }
            }
        }

        UsageDetails? usage = null;
        if (root.TryGetProperty("usage", out var usageObj) && usageObj.ValueKind == JsonValueKind.Object)
        {
            long? prompt = usageObj.TryGetProperty("prompt_tokens", out var p) && p.TryGetInt64(out var pv) ? pv : null;
            long? completion = usageObj.TryGetProperty("completion_tokens", out var c) && c.TryGetInt64(out var cv) ? cv : null;
            long? total = usageObj.TryGetProperty("total_tokens", out var t) && t.TryGetInt64(out var tv) ? tv : null;
            usage = new UsageDetails
            {
                InputTokenCount = prompt,
                OutputTokenCount = completion,
                TotalTokenCount = total ?? ((prompt ?? 0) + (completion ?? 0))
            };
        }

        var response = new ChatResponse(new ChatMessage(ChatRole.Assistant, textOut.Trim()))
        {
            ModelId = root.TryGetProperty("model", out var mProp) && mProp.ValueKind == JsonValueKind.String ? mProp.GetString() : model,
            Usage = usage
        };
        return response;
    }

    public async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(
        IEnumerable<ChatMessage> messages,
        ChatOptions? options = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var full = await GetResponseAsync(messages, options, cancellationToken).ConfigureAwait(false);
        yield return new ChatResponseUpdate(ChatRole.Assistant, full.Text)
        {
            ModelId = full.ModelId
        };
    }

    public object? GetService(Type serviceType, object? serviceKey = null)
    {
        ArgumentNullException.ThrowIfNull(serviceType);
        if (serviceKey is null && serviceType == typeof(ChatClientMetadata))
        {
            return _metadata;
        }
        return serviceKey is null && serviceType.IsInstanceOfType(this) ? this : null;
    }

    public void Dispose()
    {
        // HttpClient lifetime is owned by IHttpClientFactory.
    }
}
