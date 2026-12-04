using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;

public class JwtTokenService : ITokenService
{
    private readonly IConfiguration _configuration;

    public JwtTokenService(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public string GenerateToken(IEnumerable<Claim> claims, DateTime expiresAt)
    {
        string signingKey = _configuration[Constants.SigningKeyName] ??
            throw new InvalidOperationException("No key to authenticate specified");
        Console.WriteLine($"The key is: ${signingKey}");
        byte[] bytes = Encoding.UTF8.GetBytes(signingKey);
        Console.WriteLine($"The byte count is: {bytes.Length}");
        var symmetricKey = new SymmetricSecurityKey(bytes);
        var signingCredentials = new SigningCredentials(symmetricKey, SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(claims: claims, expires: expiresAt, signingCredentials: signingCredentials);
        var handler = new JwtSecurityTokenHandler();
        return handler.WriteToken(token);
    }
}