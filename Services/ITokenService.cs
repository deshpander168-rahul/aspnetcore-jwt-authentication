using System.Security.Claims;

public interface ITokenService
{
    TokenResult GenerateToken(IEnumerable<Claim> claims);
}