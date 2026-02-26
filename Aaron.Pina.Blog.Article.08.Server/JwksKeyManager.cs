using Microsoft.Extensions.Caching.Distributed;
using Microsoft.IdentityModel.Tokens;
using System.Security.Cryptography;
using System.Text.Json;

namespace Aaron.Pina.Blog.Article._08.Server;

public class JwksKeyManager(IDistributedCache cache)
{
    public async Task<RsaSecurityKey> GetOrCreateSigningKeyAsync()
    {
        var index = await GetKeyEntriesAsync();
        if (index.Count <= 0) return await RotateKeyAsync();
        var active = index.Last();
        var key = await LoadKeyAsync(active.Kid, includePrivate: true);
        if (key is not null) return key;
        return await RotateKeyAsync();
    }

    public async Task<RsaSecurityKey> RotateKeyAsync()
    {
        using var rsa = RSA.Create(2048);
        var kid = Guid.CreateVersion7().ToString();
        var privateParams = rsa.ExportParameters(true);
        var json = JsonSerializer.Serialize(new RsaKey(privateParams));
        await cache.SetStringAsync(RedisKeys.JwksKey(kid), json, new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = TimeSpan.FromDays(90)
        });
        var entries = await GetKeyEntriesAsync();
        entries.Add(new JwksKeyEntry(kid));
        await SaveKeyEntriesAsync(entries);
        return new RsaSecurityKey(privateParams) { KeyId = kid };
    }

    public async Task<JsonWebKeySet> GetAllPublicKeysAsync()
    {
        var entries = await GetKeyEntriesAsync();
        var jwks = new JsonWebKeySet();
        foreach (var entry in entries)
        {
            var key = await LoadKeyAsync(entry.Kid, includePrivate: false);
            if (key is null) continue;
            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(key);
            jwk.Alg = SecurityAlgorithms.RsaSha256;
            jwk.Kid = entry.Kid;
            jwk.Use = "sig";
            jwks.Keys.Add(jwk);
        }
        return jwks;
    }

    public async Task<RsaSecurityKey> GetSigningKeyWithKidAsync()
    {
        var key = await GetOrCreateSigningKeyAsync();
        var entries = await GetKeyEntriesAsync();
        key.KeyId = entries.Last().Kid;
        return key;
    }

    private async Task<RsaSecurityKey?> LoadKeyAsync(string kid, bool includePrivate)
    {
        var json = await cache.GetStringAsync(RedisKeys.JwksKey(kid));
        if (json is null) return null;
        var rsaKey = JsonSerializer.Deserialize<RsaKey>(json);
        if (rsaKey is null) return null;
        var parameters = includePrivate ? rsaKey.ToRsaParameters() : rsaKey.ToPublicRsaParameters();
        return new RsaSecurityKey(parameters) { KeyId = kid };
    }

    private async Task<List<JwksKeyEntry>> GetKeyEntriesAsync()
    {
        var json = await cache.GetStringAsync(RedisKeys.JwksKeyEntries());
        if (json is null) return [];
        return JsonSerializer.Deserialize<List<JwksKeyEntry>>(json) ?? [];
    }

    private async Task SaveKeyEntriesAsync(List<JwksKeyEntry> entries)
    {
        var json = JsonSerializer.Serialize(entries);
        await cache.SetStringAsync(RedisKeys.JwksKeyEntries(), json,
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = TimeSpan.FromDays(365) });
    }
}
