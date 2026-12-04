using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

public class JwtTokenService : ITokenService
{
    private readonly JwtOptions _options;

    public JwtTokenService(IOptions<JwtOptions> options)
    {
        _options = options.Value;
    }

    public TokenResult GenerateToken(IEnumerable<Claim> claims)
    {
        string signingKey = _options.SigningKey ?? throw new InvalidOperationException("No key to authenticate specified");
        Console.WriteLine($"The key is: ${signingKey}");
        byte[] bytes = Encoding.UTF8.GetBytes(signingKey);
        Console.WriteLine($"The byte count is: {bytes.Length}");
        var symmetricKey = new SymmetricSecurityKey(bytes);
        var expiry = DateTime.UtcNow.AddMinutes(_options.ExpirationMinutes);
        var signingCredentials = new SigningCredentials(symmetricKey, SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(
            claims: claims, expires: expiry,
            signingCredentials: signingCredentials);
        var handler = new JwtSecurityTokenHandler();
        return new TokenResult(handler.WriteToken(token), expiry);
    }
}