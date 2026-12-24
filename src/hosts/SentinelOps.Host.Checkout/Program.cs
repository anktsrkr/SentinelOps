using SentinelOps.Host.Checkout;

var builder = WebApplication.CreateBuilder(args);
builder.AddCheckoutHostServices();

var app = builder.Build();
app.MapCheckoutEndpoints();

await app.InitializeCheckoutStorageOnStartupAsync();
app.Run();

public partial class Program;
