using SentinelOps.Host.Mcp;

var builder = WebApplication.CreateBuilder(args);
builder.AddMcpHostServices();

var app = builder.Build();
app.MapMcpHostEndpoints();

app.Run();
