using SentinelOps.Host.Agents;

var builder = WebApplication.CreateBuilder(args);
builder.AddAgentsHostServices();

var app = builder.Build();
app.MapAgentsHostEndpoints();

app.Run();
