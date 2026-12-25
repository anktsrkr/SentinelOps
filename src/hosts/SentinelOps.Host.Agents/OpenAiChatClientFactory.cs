using System.ClientModel;
using System.ClientModel.Primitives;
using Microsoft.Extensions.AI;
using OpenAI;

namespace SentinelOps.Host.Agents;

/// <summary>
/// Creates an official OpenAI SDK <see cref="IChatClient"/> via
/// <c>Microsoft.Extensions.AI.OpenAI</c>, pointed at Cloudflare Workers AI
/// (<c>OPENAI_BASE_URL</c>, <c>OPENAI_MODEL</c>, <c>OPENAI_API_KEY</c>).
/// </summary>
public static class OpenAiChatClientFactory
{
    public const string HttpClientName = "openai-compat";

    public static IChatClient Create(AgentsHostOptions options, HttpClient? httpClient = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!options.IsLlmConfigured)
        {
            throw new InvalidOperationException("OPENAI_API_KEY, OPENAI_BASE_URL, and OPENAI_MODEL must be configured.");
        }

        var clientOptions = new OpenAIClientOptions
        {
            Endpoint = new Uri(options.OpenAiBaseUrl)
        };

        if (httpClient is not null)
        {
            clientOptions.Transport = new HttpClientPipelineTransport(httpClient);
        }

        return new OpenAIClient(new ApiKeyCredential(options.OpenAiApiKey!), clientOptions)
            .GetChatClient(options.OpenAiModel)
            .AsIChatClient();
    }
}
