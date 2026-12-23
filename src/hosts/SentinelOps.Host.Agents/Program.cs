using SentinelOps.ServiceDefaults;

var builder = WebApplication.CreateBuilder(args);
builder.AddSentinelOpsDefaults("sentinelops-agents");

var app = builder.Build();
app.MapSentinelOpsHealthEndpoints(includeDb: false, includeRedis: true);

app.Run();
