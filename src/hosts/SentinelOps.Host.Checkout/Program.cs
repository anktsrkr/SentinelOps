using SentinelOps.ServiceDefaults;

var builder = WebApplication.CreateBuilder(args);
builder.AddSentinelOpsDefaults("sentinelops-checkout");

var app = builder.Build();
app.MapSentinelOpsHealthEndpoints(includeDb: true, includeRedis: false);

app.Run();
