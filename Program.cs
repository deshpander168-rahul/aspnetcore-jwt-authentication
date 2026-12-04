using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateBuilder(args);
string authSchemeName = "CustomAuthHandler";
builder.Services
    .AddAuthentication(authSchemeName)
    .AddScheme<AuthenticationSchemeOptions, CustomAuthenticationHandler>(authSchemeName, options =>
    {
        // your options.
    });
builder.Services.AddScoped<ITokenService, JwtTokenService>();
builder.Services.AddAuthorization();
builder.Services.AddOptions<JwtOptions>()
    .Bind(builder.Configuration.GetSection(JwtOptions.SectionName))
    .Validate(options => !string.IsNullOrWhiteSpace(options.SigningKey), "Signing key is required.")
    .Validate(options => options.ExpirationMinutes > 0, "Expiration in minutes should be >= 0")
    .ValidateOnStart();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", () => "Hello World!");

app.MapGet("/hello", (HttpContext context) =>
{
    return Results.Ok($"Thanks, welcome to our page, {context?.User?.Identity?.Name} ");
}).RequireAuthorization();


app.MapPost("/auth", ([FromBody] Credentials credentials, ITokenService tokenService) =>
{
    if (credentials.Username == "chandler" && credentials.Password == "password")
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "chandler"),
            new(ClaimTypes.StateOrProvince, "ontario"),
            new(ClaimTypes.Country, "canada"),
            new(ClaimTypes.Email, "james@gmail.com")
        };
        DateTime expiry = DateTime.UtcNow.AddSeconds(10);
        return Results.Ok(tokenService.GenerateToken(claims));
    }
    return Results.Problem(detail: "Invalid credentials", statusCode: StatusCodes.Status401Unauthorized);
}).AllowAnonymous(); // since this endpoint supports JWT token creation.

app.Run();
