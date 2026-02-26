namespace Aaron.Pina.Blog.Article._08.Server;

public static class RedisKeys
{
    private const string Root = "jwt-server";
    
    public static string Blacklist(string jti) => $"{Root}:blacklist:{jti}";
    public static string JwksKey(string kid)   => $"{Root}:jwks:keys:{kid}";
    public static string JwksKeyEntries()      => $"{Root}:jwks:key-entries";
}
