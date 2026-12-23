using SentinelOps.ServiceDefaults;

var builder = WebApplication.CreateBuilder(args);
builder.AddSentinelOpsDefaults("sentinelops-mcp");

var app = builder.Build();
app.MapSentinelOpsHealthEndpoints(includeDb: false, includeRedis: false);

app.Run();
