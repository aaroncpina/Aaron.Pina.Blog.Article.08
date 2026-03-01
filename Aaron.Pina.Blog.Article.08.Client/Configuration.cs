namespace Aaron.Pina.Blog.Article._08.Client;

public static class Configuration
{
    public static class TokenServer
    {
        public static Action<HttpClient> HttpClientSettings(int port) =>
            client =>
            {
                client.BaseAddress = new Uri($"https://localhost:{port}");
                client.Timeout = TimeSpan.FromSeconds(10);
            };

        public static HttpMessageHandler HttpMessageHandlerSettings() =>
            new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback =
                    HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
            };

        public static Func<IServiceProvider, DelegatingHandler> HttpMessageHandlerFor(string role) =>
            provider =>
            {
                var factory = provider.GetRequiredService<Func<string, TokenRefreshHandler>>();
                return factory(role);
            };

        public static Func<string, TokenRefreshHandler> TokenRefreshHandlerFactory(IServiceProvider provider) =>
            role =>
            {
                var repository = provider.GetRequiredService<TokenRepository>();
                return new TokenRefreshHandler(repository.TokenStores[role]);
            };
    }
}
