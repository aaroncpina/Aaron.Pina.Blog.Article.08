using Microsoft.Extensions.Caching.Distributed;
using Microsoft.IdentityModel.Tokens;
using System.Security.Cryptography;
using System.Text.Json;

namespace Aaron.Pina.Blog.Article._08.Server;

public class JwksKeyManager(IDistributedCache cache, ILogger<JwksKeyManager> logger)
{
    public async Task<RsaSecurityKey> GetOrCreateSigningKeyAsync()
    {
        var index = await GetKeyIndexAsync();
        if (index.Count > 0)
        {
            var active = index.Last();
            var key = await LoadKeyAsync(active.Kid, includePrivate: true);
            if (key is not null) return key;
        }
        return await RotateKeyAsync();
    }

    public async Task<RsaSecurityKey> RotateKeyAsync()
    {
        using var rsa = RSA.Create(2048);
        var kid = Guid.CreateVersion7().ToString();
        var privateParams = rsa.ExportParameters(true);
        var json = JsonSerializer.Serialize(new RsaKeyData(privateParams));
        await cache.SetStringAsync(RedisKeys.JwksKey(kid), json, new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = TimeSpan.FromDays(90)
        });
        var index = await GetKeyIndexAsync();
        index.Add(new KeyEntry(kid));
        await SaveKeyIndexAsync(index);
        logger.LogInformation("Rotated to new signing key: {Kid}", kid);
        return new RsaSecurityKey(privateParams) { KeyId = kid };
    }

    public async Task<List<JsonWebKey>> GetAllPublicKeysAsync()
    {
        var index = await GetKeyIndexAsync();
        var jwks = new List<JsonWebKey>();
        foreach (var entry in index)
        {
            var key = await LoadKeyAsync(entry.Kid, includePrivate: false);
            if (key is null) continue;
            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(key);
            jwk.Alg = SecurityAlgorithms.RsaSha256;
            jwk.Kid = entry.Kid;
            jwk.Use = "sig";
            jwks.Add(jwk);
        }
        return jwks;
    }

    public async Task<RsaSecurityKey> GetSigningKeyWithKidAsync()
    {
        var key = await GetOrCreateSigningKeyAsync();
        var index = await GetKeyIndexAsync();
        key.KeyId = index.Last().Kid;
        return key;
    }

    private async Task<RsaSecurityKey?> LoadKeyAsync(string kid, bool includePrivate)
    {
        var json = await cache.GetStringAsync(RedisKeys.JwksKey(kid));
        if (json is null) return null;
        var data = JsonSerializer.Deserialize<RsaKeyData>(json);
        if (data is null) return null;
        var parameters = includePrivate ? data.ToRsaParameters() : data.ToPublicRsaParameters();
        return new RsaSecurityKey(parameters) { KeyId = kid };
    }

    private async Task<List<KeyEntry>> GetKeyIndexAsync()
    {
        var json = await cache.GetStringAsync(RedisKeys.JwksIndex());
        if (json is null) return [];
        return JsonSerializer.Deserialize<List<KeyEntry>>(json) ?? [];
    }

    private async Task SaveKeyIndexAsync(List<KeyEntry> index)
    {
        var json = JsonSerializer.Serialize(index);
        await cache.SetStringAsync(RedisKeys.JwksIndex(), json, new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = TimeSpan.FromDays(365)
        });
    }
}
