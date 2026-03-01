namespace Aaron.Pina.Blog.Article._08.Shared;

public static class Api
{
    public static Dictionary<string, int> Targets { get; } = new()
    {
        ["server"] = 5001,
        ["other"]  = 5003
    };
}
