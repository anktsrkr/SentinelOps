using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ModelContextProtocol.Protocol;

namespace SentinelOps.Host.Mcp.Clients;

public sealed partial class GitHubDemoClient
{
    public const string HttpClientName = "mcp-github";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly McpHostOptions _options;

    public GitHubDemoClient(IHttpClientFactory httpClientFactory, McpHostOptions options)
    {
        _httpClientFactory = httpClientFactory;
        _options = options;
    }

    public async Task<CallToolResult> GetCommitDiffAsync(
        string baseRef,
        string headRef,
        string? repo = null,
        CancellationToken cancellationToken = default)
    {
        if (!TryValidateRepo(repo, out var allowedRepo, out var repoError))
        {
            return McpToolHelpers.ErrorResult(repoError!, statusCode: 403, code: "repo_forbidden");
        }

        if (string.IsNullOrWhiteSpace(baseRef) || string.IsNullOrWhiteSpace(headRef))
        {
            return McpToolHelpers.ErrorResult("Both baseRef and headRef are required.");
        }

        var path = $"/repos/{allowedRepo}/compare/{Uri.EscapeDataString(baseRef.Trim())}...{Uri.EscapeDataString(headRef.Trim())}";
        return await SendGitHubRequestAsync(HttpMethod.Get, path, body: null, requireToken: false, cancellationToken).ConfigureAwait(false);
    }

    public async Task<CallToolResult> ReadRepoFileAsync(
        string filePath,
        string? gitRef = null,
        string? repo = null,
        CancellationToken cancellationToken = default)
    {
        if (!TryValidateRepo(repo, out var allowedRepo, out var repoError))
        {
            return McpToolHelpers.ErrorResult(repoError!, statusCode: 403, code: "repo_forbidden");
        }

        if (!TryValidateRelativePath(filePath, out var cleanPath, out var pathError))
        {
            return McpToolHelpers.ErrorResult(pathError!, statusCode: 400, code: "invalid_path");
        }

        var escapedPath = string.Join("/", cleanPath.Split('/').Select(Uri.EscapeDataString));
        var query = string.IsNullOrWhiteSpace(gitRef) ? string.Empty : $"?ref={Uri.EscapeDataString(gitRef.Trim())}";
        var path = $"/repos/{allowedRepo}/contents/{escapedPath}{query}";

        var result = await SendGitHubRequestAsync(HttpMethod.Get, path, body: null, requireToken: false, cancellationToken).ConfigureAwait(false);
        if (result.IsError == true || result.Content.FirstOrDefault() is not TextContentBlock block)
        {
            return result;
        }

        try
        {
            var node = JsonNode.Parse(block.Text);
            if (node is JsonObject obj &&
                string.Equals(obj["encoding"]?.GetValue<string>(), "base64", StringComparison.OrdinalIgnoreCase) &&
                obj["content"]?.GetValue<string>() is { } b64)
            {
                var raw = Encoding.UTF8.GetString(Convert.FromBase64String(b64.Replace("\n", "").Replace("\r", "")));
                return McpToolHelpers.SuccessJson(new
                {
                    repo = allowedRepo,
                    path = cleanPath,
                    @ref = gitRef ?? "default",
                    sha = obj["sha"]?.GetValue<string>(),
                    content = McpToolHelpers.ScrubAndTruncate(raw, _options.MaxResponseBytes - 512)
                }, _options.MaxResponseBytes);
            }
        }
        catch
        {
            // Fall through and return raw scrubbed response.
        }

        return result;
    }

    public async Task<CallToolResult> SearchRepoCodeAsync(
        string query,
        string? repo = null,
        CancellationToken cancellationToken = default)
    {
        if (!TryValidateRepo(repo, out var allowedRepo, out var repoError))
        {
            return McpToolHelpers.ErrorResult(repoError!, statusCode: 403, code: "repo_forbidden");
        }

        if (string.IsNullOrWhiteSpace(query))
        {
            return McpToolHelpers.ErrorResult("Search query is required.");
        }

        var scopedQuery = $"{query.Trim()} repo:{allowedRepo}";
        var path = $"/search/code?q={Uri.EscapeDataString(scopedQuery)}&per_page=10";
        return await SendGitHubRequestAsync(HttpMethod.Get, path, body: null, requireToken: true, cancellationToken).ConfigureAwait(false);
    }

    public async Task<CallToolResult> OpenFixPrAsync(
        string headBranch,
        string title,
        string body,
        string filePath,
        string updatedContent,
        string baseBranch = "main",
        string? repo = null,
        bool draft = true,
        CancellationToken cancellationToken = default)
    {
        if (!TryValidateRepo(repo, out var allowedRepo, out var repoError))
        {
            return McpToolHelpers.ErrorResult(repoError!, statusCode: 403, code: "repo_forbidden");
        }

        if (string.IsNullOrWhiteSpace(_options.DemoGitHubToken))
        {
            return McpToolHelpers.ErrorResult("DEMO_GITHUB_TOKEN is not configured.", statusCode: 503, code: "unconfigured");
        }

        var normalizedHead = headBranch?.Trim() ?? string.Empty;
        if (string.Equals(normalizedHead, "main", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(normalizedHead, "master", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(normalizedHead, baseBranch.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return McpToolHelpers.ErrorResult("Direct commits/PRs from main/master/base branch are forbidden.", statusCode: 403, code: "protected_branch");
        }

        if (!FixBranchRegex().IsMatch(normalizedHead))
        {
            return McpToolHelpers.ErrorResult("headBranch must start with 'fix/' and contain only safe characters.", statusCode: 400, code: "invalid_branch");
        }

        if (!TryValidateRelativePath(filePath, out var cleanPath, out var pathError))
        {
            return McpToolHelpers.ErrorResult(pathError!, statusCode: 400, code: "invalid_path");
        }

        if (string.IsNullOrWhiteSpace(title))
        {
            return McpToolHelpers.ErrorResult("PR title is required.");
        }

        // 1. Resolve base branch commit SHA.
        var refResp = await SendGitHubRawAsync(HttpMethod.Get, $"/repos/{allowedRepo}/git/ref/heads/{Uri.EscapeDataString(baseBranch.Trim())}", null, cancellationToken).ConfigureAwait(false);
        if (!refResp.Ok)
        {
            return McpToolHelpers.ErrorResult($"Failed to read base branch ref: {refResp.Body}", (int)refResp.StatusCode, "downstream_error");
        }

        var baseSha = JsonNode.Parse(refResp.Body)?["object"]?["sha"]?.GetValue<string>();
        if (string.IsNullOrWhiteSpace(baseSha))
        {
            return McpToolHelpers.ErrorResult("Base branch SHA missing from GitHub response.", statusCode: 502);
        }

        // 2. Create fix/* branch ref.
        var createRefPayload = new JsonObject
        {
            ["ref"] = $"refs/heads/{normalizedHead}",
            ["sha"] = baseSha
        };
        var createRef = await SendGitHubRawAsync(HttpMethod.Post, $"/repos/{allowedRepo}/git/refs", createRefPayload, cancellationToken).ConfigureAwait(false);
        if (!createRef.Ok)
        {
            return McpToolHelpers.ErrorResult($"Failed to create branch '{normalizedHead}': {createRef.Body}", (int)createRef.StatusCode, "downstream_error");
        }

        // 3. Read existing file SHA if present (required for updating an existing file).
        var escapedPath = string.Join("/", cleanPath.Split('/').Select(Uri.EscapeDataString));
        string? existingSha = null;
        var existingFile = await SendGitHubRawAsync(HttpMethod.Get, $"/repos/{allowedRepo}/contents/{escapedPath}?ref={Uri.EscapeDataString(normalizedHead)}", null, cancellationToken).ConfigureAwait(false);
        if (existingFile.Ok)
        {
            existingSha = TryGetStringProperty(existingFile.Body, "sha");
        }

        // 4. Commit updated file strictly on the fix/* branch.
        var commitPayload = new JsonObject
        {
            ["message"] = McpToolHelpers.ScrubAndTruncate(title, 200),
            ["content"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(updatedContent ?? string.Empty)),
            ["branch"] = normalizedHead
        };
        if (!string.IsNullOrWhiteSpace(existingSha))
        {
            commitPayload["sha"] = existingSha;
        }

        var putContent = await SendGitHubRawAsync(HttpMethod.Put, $"/repos/{allowedRepo}/contents/{escapedPath}", commitPayload, cancellationToken).ConfigureAwait(false);
        if (!putContent.Ok)
        {
            return McpToolHelpers.ErrorResult($"Failed to commit file on '{normalizedHead}': {putContent.Body}", (int)putContent.StatusCode, "downstream_error");
        }

        // 5. Open Pull Request against base branch.
        var prPayload = new JsonObject
        {
            ["title"] = McpToolHelpers.ScrubAndTruncate(title, 200),
            ["head"] = normalizedHead,
            ["base"] = baseBranch.Trim(),
            ["body"] = McpToolHelpers.ScrubAndTruncate(body, 4000),
            ["draft"] = draft
        };

        var createPr = await SendGitHubRawAsync(HttpMethod.Post, $"/repos/{allowedRepo}/pulls", prPayload, cancellationToken).ConfigureAwait(false);
        if (!createPr.Ok)
        {
            return McpToolHelpers.ErrorResult($"Failed to open pull request: {createPr.Body}", (int)createPr.StatusCode, "downstream_error");
        }

        var prNode = TryParseJsonNode(createPr.Body);
        return McpToolHelpers.SuccessJson(new
        {
            repo = allowedRepo,
            branch = normalizedHead,
            baseBranch = baseBranch.Trim(),
            draft,
            pullRequest = new
            {
                number = prNode?["number"]?.GetValue<int>(),
                url = prNode?["html_url"]?.GetValue<string>(),
                state = prNode?["state"]?.GetValue<string>(),
                title = prNode?["title"]?.GetValue<string>()
            }
        }, _options.MaxResponseBytes);
    }

    public async Task<CallToolResult> CommentOnPrAsync(
        int pullNumber,
        string commentBody,
        string? repo = null,
        CancellationToken cancellationToken = default)
    {
        if (!TryValidateRepo(repo, out var allowedRepo, out var repoError))
        {
            return McpToolHelpers.ErrorResult(repoError!, statusCode: 403, code: "repo_forbidden");
        }

        if (pullNumber <= 0)
        {
            return McpToolHelpers.ErrorResult("pullNumber must be positive.");
        }

        if (string.IsNullOrWhiteSpace(commentBody))
        {
            return McpToolHelpers.ErrorResult("commentBody is required.");
        }

        var payload = new JsonObject
        {
            ["body"] = McpToolHelpers.ScrubAndTruncate(commentBody, 4000)
        };

        return await SendGitHubRequestAsync(
            HttpMethod.Post,
            $"/repos/{allowedRepo}/issues/{pullNumber}/comments",
            payload,
            requireToken: true,
            cancellationToken).ConfigureAwait(false);
    }

    private bool TryValidateRepo(string? requestedRepo, out string allowedRepo, out string? error)
    {
        allowedRepo = _options.DemoGitHubRepo;
        if (string.IsNullOrWhiteSpace(requestedRepo))
        {
            error = null;
            return true;
        }

        if (!string.Equals(requestedRepo.Trim(), allowedRepo, StringComparison.OrdinalIgnoreCase))
        {
            error = $"Repository '{requestedRepo}' is forbidden; mcp-github is strictly scoped to '{allowedRepo}'.";
            return false;
        }

        error = null;
        return true;
    }

    private static bool TryValidateRelativePath(string? filePath, out string cleanPath, out string? error)
    {
        cleanPath = (filePath ?? string.Empty).Trim().Replace('\\', '/').TrimStart('/');
        if (string.IsNullOrWhiteSpace(cleanPath) || cleanPath.Contains("..", StringComparison.Ordinal) || cleanPath.Contains('\0'))
        {
            error = "Invalid relative repository file path.";
            return false;
        }

        error = null;
        return true;
    }

    private async Task<CallToolResult> SendGitHubRequestAsync(
        HttpMethod method,
        string path,
        JsonObject? body,
        bool requireToken,
        CancellationToken cancellationToken)
    {
        if (requireToken && string.IsNullOrWhiteSpace(_options.DemoGitHubToken))
        {
            return McpToolHelpers.ErrorResult("DEMO_GITHUB_TOKEN is not configured.", statusCode: 503, code: "unconfigured");
        }

        try
        {
            var (ok, statusCode, text) = await SendGitHubRawAsync(method, path, body, cancellationToken).ConfigureAwait(false);
            if (!ok)
            {
                return McpToolHelpers.ErrorResult($"GitHub API error: {text}", (int)statusCode, "downstream_error");
            }

            return new CallToolResult
            {
                IsError = false,
                Content = [new TextContentBlock { Text = text }]
            };
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return McpToolHelpers.ErrorResult($"Failed to reach GitHub API: {ex.GetType().Name}", statusCode: 502, code: "network_error");
        }
    }

    private async Task<(bool Ok, System.Net.HttpStatusCode StatusCode, string Body)> SendGitHubRawAsync(
        HttpMethod method,
        string path,
        JsonObject? body,
        CancellationToken cancellationToken)
    {
        var client = _httpClientFactory.CreateClient(HttpClientName);
        using var req = new HttpRequestMessage(method, $"{_options.GitHubApiBaseUrl}{path}");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        req.Headers.UserAgent.ParseAdd("SentinelOps-MCP/1.0");
        req.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");
        if (!string.IsNullOrWhiteSpace(_options.DemoGitHubToken))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _options.DemoGitHubToken);
        }

        if (body is not null)
        {
            req.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        }

        using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        return await McpToolHelpers.ReadBoundedAsync(resp, _options.MaxResponseBytes, cancellationToken).ConfigureAwait(false);
    }

    private static JsonNode? TryParseJsonNode(string raw)
    {
        try { return JsonNode.Parse(raw); } catch { return null; }
    }

    private static string? TryGetStringProperty(string raw, string name) =>
        TryParseJsonNode(raw)?[name]?.GetValue<string>();

    [GeneratedRegex(@"^fix/[A-Za-z0-9._\-/]+$", RegexOptions.CultureInvariant)]
    private static partial Regex FixBranchRegex();
}
