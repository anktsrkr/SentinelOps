using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelOps.A2A.Hosting;
using SentinelOps.Host.Checkout;
using Xunit;

namespace SentinelOps.Checkout.Tests;

[CollectionDefinition("CheckoutTests", DisableParallelization = true)]
public sealed class CheckoutTestCollection;

[Collection("CheckoutTests")]
public sealed class CheckoutHostTests
{
    private const string TestOpsKey = "test-ops-key-not-a-real-secret";

    private static async Task<(WebApplication App, HttpClient Client, InMemoryCheckoutStore Store, CheckoutRuntimeState State)> StartHostAsync(
        IDictionary<string, string?>? configOverrides = null,
        int poolHoldDelayMs = 120)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = "Testing"
        });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");

        if (configOverrides is not null)
        {
            builder.Configuration.AddInMemoryCollection(configOverrides);
        }

        var store = new InMemoryCheckoutStore();
        var state = new CheckoutRuntimeState { PoolHoldDelayMs = poolHoldDelayMs };
        builder.AddCheckoutHostServices(storeOverride: store, stateOverride: state);

        var app = builder.Build();
        app.MapCheckoutEndpoints();
        await app.StartAsync();

        var address = app.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!
            .Addresses.Single();

        var client = new HttpClient { BaseAddress = new Uri(address) };
        return (app, client, store, state);
    }

    private static async Task StopHostAsync(WebApplication app, HttpClient client)
    {
        client.Dispose();
        await app.StopAsync();
        await app.DisposeAsync();
    }

    private static void SetBearer(HttpClient client, string token) =>
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

    [Fact]
    public async Task Health_And_Read_Endpoints_Return_Baseline_State()
    {
        var (app, client, _, _) = await StartHostAsync(new Dictionary<string, string?>
        {
            ["CHECKOUT_OPS_KEY"] = TestOpsKey
        });
        try
        {
            var health = await client.GetAsync("/health");
            Assert.Equal(HttpStatusCode.OK, health.StatusCode);

            var status = await client.GetFromJsonAsync<CheckoutStatusResponse>("/api/checkout/status");
            Assert.NotNull(status);
            Assert.Equal("sentinelops-checkout", status.Service);
            Assert.Equal("v2.3.7", status.ReleaseVersion);
            Assert.Equal("none", status.FaultMode);
            Assert.Equal("in-memory", status.StorageMode);
            Assert.Equal(3, status.Flags.Count);
            Assert.All(status.Flags, f => Assert.False(f.Enabled));

            var deployments = await client.GetFromJsonAsync<List<DeploymentRecord>>("/api/deployments");
            Assert.NotNull(deployments);
            Assert.Single(deployments);
            Assert.Equal("v2.3.7", deployments[0].ReleaseVersion);
            Assert.Equal("Active", deployments[0].Status);
        }
        finally
        {
            await StopHostAsync(app, client);
        }
    }

    [Fact]
    public async Task Submit_Order_Persists_And_Emits_Otel_Metrics_And_Activity()
    {
        long requestCount = 0;
        var durationRecorded = false;
        var activityStarted = false;

        using var meterListener = new MeterListener();
        meterListener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == CheckoutTelemetry.TelemetryName)
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meterListener.SetMeasurementEventCallback<long>((instrument, measurement, _, _) =>
        {
            if (instrument.Name == "checkout_requests_total")
            {
                Interlocked.Add(ref requestCount, measurement);
            }
        });
        meterListener.SetMeasurementEventCallback<double>((instrument, _, _, _) =>
        {
            if (instrument.Name == "checkout_duration_ms")
            {
                durationRecorded = true;
            }
        });
        meterListener.Start();

        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == CheckoutTelemetry.TelemetryName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStarted = activity =>
            {
                if (activity.OperationName == "checkout.submit")
                {
                    activityStarted = true;
                }
            }
        };
        ActivitySource.AddActivityListener(activityListener);

        var (app, client, _, _) = await StartHostAsync();
        try
        {
            var resp = await client.PostAsJsonAsync("/api/checkout/submit", new CheckoutSubmitRequest(
                CustomerEmail: "buyer@example.com",
                AmountCents: 10000,
                Currency: "EUR",
                TaxExempt: false,
                PromoCode: "SAVE10"));

            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var body = await resp.Content.ReadFromJsonAsync<CheckoutSubmitResponse>();
            Assert.NotNull(body);
            Assert.Equal("completed", body.Status);
            Assert.Equal(1000, body.DiscountCents);
            Assert.Equal(1800, body.TaxCents);
            Assert.Equal(10800, body.TotalCents);
            Assert.False(string.IsNullOrWhiteSpace(body.TraceId));

            var orders = await client.GetFromJsonAsync<List<DemoOrderRecord>>("/api/orders?limit=5");
            Assert.NotNull(orders);
            Assert.Contains(orders, o => o.Id == body.OrderId && o.TraceId == body.TraceId);

            Assert.True(Interlocked.Read(ref requestCount) >= 1);
            Assert.True(durationRecorded);
            Assert.True(activityStarted);
        }
        finally
        {
            await StopHostAsync(app, client);
        }
    }

    [Fact]
    public async Task BadDeploy_Throws_DivideByZero_And_Rollback_Restores_200()
    {
        var divideByZeroMetrics = 0L;
        using var meterListener = new MeterListener();
        meterListener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == CheckoutTelemetry.TelemetryName && instrument.Name == "checkout_errors_total")
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meterListener.SetMeasurementEventCallback<long>((_, measurement, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == "exception_type" && string.Equals(tag.Value?.ToString(), nameof(DivideByZeroException), StringComparison.Ordinal))
                {
                    Interlocked.Add(ref divideByZeroMetrics, measurement);
                }
            }
        });
        meterListener.Start();

        var (app, client, _, _) = await StartHostAsync(new Dictionary<string, string?>
        {
            ["CHECKOUT_OPS_KEY"] = TestOpsKey
        });
        try
        {
            SetBearer(client, TestOpsKey);
            var inject = await client.PostAsJsonAsync("/ops/faults/inject", new InjectFaultRequest("bad-deploy", true));
            Assert.Equal(HttpStatusCode.OK, inject.StatusCode);

            var failResp = await client.PostAsJsonAsync("/api/checkout/submit", new CheckoutSubmitRequest(
                CustomerEmail: "tax@example.com",
                AmountCents: 5000,
                TaxExempt: true));
            Assert.Equal(HttpStatusCode.InternalServerError, failResp.StatusCode);
            var failJson = await failResp.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(nameof(DivideByZeroException), failJson.GetProperty("exceptionType").GetString());
            Assert.Equal("v2.3.8", failJson.GetProperty("releaseVersion").GetString());
            Assert.True(Interlocked.Read(ref divideByZeroMetrics) >= 1);

            var rollback = await client.PostAsJsonAsync("/ops/deployments/rollback", new RollbackRequest("v2.3.7", "unit test rollback"));
            Assert.Equal(HttpStatusCode.OK, rollback.StatusCode);

            var recoveredResp = await client.PostAsJsonAsync("/api/checkout/submit", new CheckoutSubmitRequest(
                CustomerEmail: "tax@example.com",
                AmountCents: 5000,
                TaxExempt: true));
            Assert.Equal(HttpStatusCode.OK, recoveredResp.StatusCode);
            var recovered = await recoveredResp.Content.ReadFromJsonAsync<CheckoutSubmitResponse>();
            Assert.NotNull(recovered);
            Assert.Equal("v2.3.7", recovered.ReleaseVersion);
            Assert.Equal(0, recovered.TaxCents);
        }
        finally
        {
            await StopHostAsync(app, client);
        }
    }

    [Fact]
    public async Task CodeBug_Throws_NullReference_And_Disabling_Flag_Restores_200()
    {
        var (app, client, _, _) = await StartHostAsync(new Dictionary<string, string?>
        {
            ["CHECKOUT_OPS_KEY"] = TestOpsKey
        });
        try
        {
            SetBearer(client, TestOpsKey);
            var enableFlag = await client.PostAsJsonAsync("/ops/flags", new SetFlagRequest(CheckoutFlagKeys.PromoV2, true));
            Assert.Equal(HttpStatusCode.OK, enableFlag.StatusCode);

            var failResp = await client.PostAsJsonAsync("/api/checkout/submit", new CheckoutSubmitRequest(
                CustomerEmail: "promo@example.com",
                AmountCents: 4000,
                PromoCode: "LEGACY_NULL_META"));
            Assert.Equal(HttpStatusCode.InternalServerError, failResp.StatusCode);
            var failJson = await failResp.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(nameof(NullReferenceException), failJson.GetProperty("exceptionType").GetString());

            var disableFlag = await client.PostAsJsonAsync("/ops/flags", new SetFlagRequest(CheckoutFlagKeys.PromoV2, false));
            Assert.Equal(HttpStatusCode.OK, disableFlag.StatusCode);

            var okResp = await client.PostAsJsonAsync("/api/checkout/submit", new CheckoutSubmitRequest(
                CustomerEmail: "promo@example.com",
                AmountCents: 4000,
                PromoCode: "LEGACY_NULL_META"));
            Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
            var okBody = await okResp.Content.ReadFromJsonAsync<CheckoutSubmitResponse>();
            Assert.NotNull(okBody);
            Assert.Equal(0, okBody.DiscountCents);
        }
        finally
        {
            await StopHostAsync(app, client);
        }
    }

    [Fact]
    public async Task PoolExhaustion_Increases_Latency_And_WaitCount_And_Recycle_Clears()
    {
        long waitMetricCount = 0;
        using var meterListener = new MeterListener();
        meterListener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == CheckoutTelemetry.TelemetryName && instrument.Name == "checkout_pool_wait_count")
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meterListener.SetMeasurementEventCallback<long>((_, measurement, _, _) =>
        {
            Interlocked.Add(ref waitMetricCount, measurement);
        });
        meterListener.Start();

        var (app, client, _, state) = await StartHostAsync(
            new Dictionary<string, string?> { ["CHECKOUT_OPS_KEY"] = TestOpsKey },
            poolHoldDelayMs: 120);
        try
        {
            SetBearer(client, TestOpsKey);
            var inject = await client.PostAsJsonAsync("/ops/faults/inject", new InjectFaultRequest("pool-exhaustion", true));
            Assert.Equal(HttpStatusCode.OK, inject.StatusCode);

            var sw = Stopwatch.StartNew();
            var tasks = Enumerable.Range(0, 3)
                .Select(i => client.PostAsJsonAsync("/api/checkout/submit", new CheckoutSubmitRequest(
                    CustomerEmail: $"user{i}@example.com",
                    AmountCents: 2500)))
                .ToArray();
            var healthTask = client.GetAsync("/health");

            var responses = await Task.WhenAll(tasks);
            sw.Stop();
            var healthResp = await healthTask;

            Assert.Equal(HttpStatusCode.OK, healthResp.StatusCode);
            Assert.All(responses, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
            Assert.True(sw.ElapsedMilliseconds >= 220, $"Expected contention delay >=220ms, got {sw.ElapsedMilliseconds}ms.");
            Assert.True(Interlocked.Read(ref waitMetricCount) >= 3);
            Assert.True(state.GetMetricsSnapshot().TotalPoolWaits >= 3);

            var recycle = await client.PostAsJsonAsync("/ops/pool/recycle", new PoolRecycleRequest("tester", "clear contention"));
            Assert.Equal(HttpStatusCode.OK, recycle.StatusCode);
            Assert.False(state.PoolExhaustionEnabled);
            Assert.Equal(0, state.GetMetricsSnapshot().TotalPoolWaits);
        }
        finally
        {
            await StopHostAsync(app, client);
        }
    }

    [Fact]
    public async Task Ops_Endpoints_Fail_Closed_Without_Valid_Auth()
    {
        // Unconfigured host returns 503.
        var (unconfiguredApp, unconfiguredClient, _, _) = await StartHostAsync();
        try
        {
            var resp = await unconfiguredClient.PostAsJsonAsync("/ops/faults/inject", new InjectFaultRequest("bad-deploy", true));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, resp.StatusCode);
        }
        finally
        {
            await StopHostAsync(unconfiguredApp, unconfiguredClient);
        }

        // Configured host returns 401 for missing or invalid bearer tokens.
        var (app, client, _, _) = await StartHostAsync(new Dictionary<string, string?>
        {
            ["CHECKOUT_OPS_KEY"] = TestOpsKey
        });
        try
        {
            var noAuth = await client.PostAsJsonAsync("/ops/faults/inject", new InjectFaultRequest("bad-deploy", true));
            Assert.Equal(HttpStatusCode.Unauthorized, noAuth.StatusCode);

            SetBearer(client, "wrong-key");
            var badAuth = await client.PostAsJsonAsync("/ops/faults/inject", new InjectFaultRequest("bad-deploy", true));
            Assert.Equal(HttpStatusCode.Unauthorized, badAuth.StatusCode);

            SetBearer(client, TestOpsKey);
            var ok = await client.PostAsJsonAsync("/ops/faults/inject", new InjectFaultRequest("none", false));
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        }
        finally
        {
            await StopHostAsync(app, client);
        }
    }

    [Fact]
    public async Task Ops_Endpoints_Validate_Es256_Service_Jwt_Against_Pinned_Jwks()
    {
        var (kid, privatePem, jwksJson) = Es256KeyRing.GenerateKeyPairMaterial("checkout-test-kid");
        using var signer = Es256KeyRing.FromPemAndJwks(kid, privatePem, jwksJson);

        var (otherKid, otherPem, otherJwks) = Es256KeyRing.GenerateKeyPairMaterial("untrusted-kid");
        using var untrustedSigner = Es256KeyRing.FromPemAndJwks(otherKid, otherPem, otherJwks);

        var (app, client, _, _) = await StartHostAsync(new Dictionary<string, string?>
        {
            ["SENTINELOPS_JWKS_JSON"] = jwksJson
        });
        try
        {
            var validToken = Es256ServiceJwt.IssueToken(
                signer,
                issuer: "sentinelops-mcp",
                audience: CheckoutReleases.ServiceName,
                subject: "mcp-runtime-ops",
                lifetime: TimeSpan.FromMinutes(5));

            var wrongAudienceToken = Es256ServiceJwt.IssueToken(
                signer,
                issuer: "sentinelops-mcp",
                audience: "wrong-audience",
                subject: "mcp-runtime-ops",
                lifetime: TimeSpan.FromMinutes(5));

            var untrustedToken = Es256ServiceJwt.IssueToken(
                untrustedSigner,
                issuer: "sentinelops-mcp",
                audience: CheckoutReleases.ServiceName,
                subject: "attacker",
                lifetime: TimeSpan.FromMinutes(5));

            SetBearer(client, wrongAudienceToken);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("/ops/pool/recycle", new PoolRecycleRequest())).StatusCode);

            SetBearer(client, untrustedToken);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("/ops/pool/recycle", new PoolRecycleRequest())).StatusCode);

            SetBearer(client, validToken);
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsJsonAsync("/ops/pool/recycle", new PoolRecycleRequest("mcp-runtime-ops", "jwt verified"))).StatusCode);
        }
        finally
        {
            await StopHostAsync(app, client);
        }
    }

    [Fact]
    public async Task Ops_Endpoints_Accept_Mcp_And_Web_Issuers_And_Reject_Unknown_Issuer()
    {
        var (kid, privatePem, jwksJson) = Es256KeyRing.GenerateKeyPairMaterial("checkout-multi-iss-kid");
        using var signer = Es256KeyRing.FromPemAndJwks(kid, privatePem, jwksJson);

        // Omit CHECKOUT_JWT_ISSUER to verify default "sentinelops-mcp,sentinelops-web".
        var (app, client, _, _) = await StartHostAsync(new Dictionary<string, string?>
        {
            ["SENTINELOPS_JWKS_JSON"] = jwksJson
        });
        try
        {
            var mcpToken = Es256ServiceJwt.IssueToken(
                signer,
                issuer: "sentinelops-mcp",
                audience: CheckoutReleases.ServiceName,
                subject: "svc:sentinelops-mcp",
                lifetime: TimeSpan.FromMinutes(5));

            var webToken = Es256ServiceJwt.IssueToken(
                signer,
                issuer: "sentinelops-web",
                audience: CheckoutReleases.ServiceName,
                subject: "svc:sentinelops-web",
                lifetime: TimeSpan.FromMinutes(5));

            var evilToken = Es256ServiceJwt.IssueToken(
                signer,
                issuer: "evil-svc",
                audience: CheckoutReleases.ServiceName,
                subject: "svc:evil",
                lifetime: TimeSpan.FromMinutes(5));

            SetBearer(client, mcpToken);
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsJsonAsync("/ops/pool/recycle", new PoolRecycleRequest("svc:sentinelops-mcp", "mcp issuer"))).StatusCode);

            SetBearer(client, webToken);
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsJsonAsync("/ops/pool/recycle", new PoolRecycleRequest("svc:sentinelops-web", "web issuer"))).StatusCode);

            SetBearer(client, evilToken);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("/ops/pool/recycle", new PoolRecycleRequest("svc:evil", "blocked"))).StatusCode);
        }
        finally
        {
            await StopHostAsync(app, client);
        }
    }

    [Fact]
    public async Task Deploy_V238_Activates_BadRelease_And_Triggers_DivideByZero()
    {
        var (app, client, _, _) = await StartHostAsync(new Dictionary<string, string?>
        {
            ["CHECKOUT_OPS_KEY"] = TestOpsKey
        });
        try
        {
            SetBearer(client, TestOpsKey);
            var deploy = await client.PostAsJsonAsync("/ops/deployments/deploy", new DeployRequest("v2.3.8", "abc123", "test deploy"));
            Assert.Equal(HttpStatusCode.OK, deploy.StatusCode);

            var failResp = await client.PostAsJsonAsync("/api/checkout/submit", new CheckoutSubmitRequest(
                CustomerEmail: "inverse@example.com",
                AmountCents: 3000,
                TaxExempt: true));
            Assert.Equal(HttpStatusCode.InternalServerError, failResp.StatusCode);
        }
        finally
        {
            await StopHostAsync(app, client);
        }
    }
}
