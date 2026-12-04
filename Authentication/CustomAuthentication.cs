using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

public class CustomAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly IConfiguration _configuration;

    public CustomAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        IConfiguration configuration,
        ILoggerFactory logger,
        UrlEncoder encoder
    ) : base(options, logger, encoder)
    {
        this._configuration = configuration;
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        Endpoint? endpoint = Context.GetEndpoint();
        if (endpoint?.Metadata.GetMetadata<IAllowAnonymous>() is not null)
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }
        Console.WriteLine($"User: {Request}");
        string bearerString = "Bearer ";
        var header = Request.Headers.Authorization.ToString();
        if (string.IsNullOrEmpty(header))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }
        if (!header.StartsWith(bearerString, StringComparison.OrdinalIgnoreCase))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }
        string headerValue = header.Split(bearerString, StringSplitOptions.RemoveEmptyEntries)[0];
        var parts = headerValue.Split('.');
        if (parts.Length != 3)
        {
            return Task.FromResult(AuthenticateResult.Fail("Invalid jwt token"));
        }
        string encodedHeader = parts[0];
        string encodedPayload = parts[1];
        string encodedSignature = parts[2];
        Console.WriteLine($"encoded header: {encodedHeader}");
        Console.WriteLine($"Encoded payload: ${encodedPayload}");
        Console.WriteLine($"Encoded signature: ${encodedSignature}");

        string decodedHeader = Base64UrlEncoder.Decode(encodedHeader);
        string decodedPayload = Base64UrlEncoder.Decode(encodedPayload);
        //        string decodedSignature = Base64UrlEncoder.Decode(encodedSignature);

        Console.WriteLine($"Decoded header: {decodedHeader}");
        Console.WriteLine($"Decoded payuload: {decodedPayload}");
        //    Console.WriteLine($"Decoded signature: ${decodedSignature}");

        // get the jwt
        var token = header.Substring(bearerString.Length).Trim();
        var secretKey = _configuration[Constants.SigningKeyName] ?? throw new InvalidOperationException("No key to sign");
        byte[] bytes = System.Text.Encoding.UTF8.GetBytes(secretKey);
        var key = new SymmetricSecurityKey(bytes);
        JwtSecurityTokenHandler handler = new JwtSecurityTokenHandler();
        TokenValidationParameters tokenValidationParameters = new TokenValidationParameters()
        {
            ValidateAudience = false,
            ValidateIssuer = false,
            IssuerSigningKey = key,
            ClockSkew = TimeSpan.Zero
        };
        try
        {
            ClaimsPrincipal principal = handler.ValidateToken(token, tokenValidationParameters, out _);
            AuthenticationTicket ticket = new AuthenticationTicket(principal, Scheme.Name);

            return Task.FromResult(AuthenticateResult.Success(ticket));
        }
        catch (SecurityTokenException ex)
        {
            Console.WriteLine(ex);
            return Task.FromResult(AuthenticateResult.Fail(ex));
        }
        catch (Exception ex)
        {
            Console.WriteLine(ex);
            return Task.FromResult(AuthenticateResult.Fail(ex));
        }
    }
}