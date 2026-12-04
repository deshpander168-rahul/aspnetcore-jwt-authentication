public sealed class JwtOptions
{
    public const string SectionName = "Jwt";
    public string SigningKey { get; set; } = string.Empty;

    public int ExpirationMinutes { get; set; } = 10;
}