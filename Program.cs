using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);
string authSchemeName = "CustomAuthHandler";
builder.Services
    .AddAuthentication(authSchemeName)
    .AddScheme<AuthenticationSchemeOptions, CustomAuthenticationHandler>(authSchemeName, options =>
    {
        // your options.
    });
builder.Services.AddAuthorization();

var app = builder.Build();

// app.Use(async (HttpContext context, RequestDelegate next) =>
// {
//     Console.WriteLine($"Running before the authentication");
//     if (context.Response.Headers.ContainsKey("Blocked"))
//     {
//         context.Response.StatusCode = StatusCodes.Status401Unauthorized;
//         return;
//     }
//     await next(context);
// });

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", () => "Hello World!");


app.MapGet("/hello", (HttpContext context) =>
{
    return Results.Ok($"Thanks, welcome to our page, {context.User.Identity.Name} ");
}).RequireAuthorization();


app.MapPost("/auth", ([FromBody] Credentials credentials,
    HttpContext context, IConfiguration configuration) =>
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
        string signingKey = configuration[Constants.SigningKeyName] ??
            throw new InvalidOperationException("No key to authenticate specified");
        Console.WriteLine($"The key is: ${signingKey}");
        byte[] bytes = Encoding.UTF8.GetBytes(signingKey);
        Console.WriteLine($"The byte count is: {bytes.Length}");
        var symmetricKey = new SymmetricSecurityKey(bytes);
        var expiry = DateTime.UtcNow.AddMinutes(10);
        var signingCredentials = new SigningCredentials(symmetricKey, SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(claims: claims, expires: DateTime.UtcNow.AddMinutes(10), signingCredentials: signingCredentials);
        var handler = new JwtSecurityTokenHandler();
        var tokenString = handler.WriteToken(token);
        return Results.Ok(new { access_token = tokenString, expires_at = expiry });
    }
    return Results.Problem(detail: "Invalid credentials", statusCode: StatusCodes.Status401Unauthorized);
}).AllowAnonymous(); // since this endpoint supports JWT token creation.

app.Run();
