using SentinelOps.Host.Web;

var builder = WebApplication.CreateBuilder(args);
builder.AddWebHostServices();

var app = builder.Build();
app.MapWebHostEndpoints();

app.Run();
