namespace Aaron.Pina.Blog.Article._08.Server;

public class JwksConfig
{
    public TimeSpan PrivateKeyLifetime { get; init; }
    public TimeSpan PublicKeyLifetime  { get; init; }
}
