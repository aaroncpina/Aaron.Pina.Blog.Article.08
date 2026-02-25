using System.Security.Cryptography;

namespace Aaron.Pina.Blog.Article._08.Server;

public class RsaKeyData
{
    public byte[] Modulus  { get; init; } = [];
    public byte[] Exponent { get; init; } = [];
    public byte[] D        { get; init; } = [];
    public byte[] P        { get; init; } = [];
    public byte[] Q        { get; init; } = [];
    public byte[] Dp       { get; init; } = [];
    public byte[] Dq       { get; init; } = [];
    public byte[] InverseQ { get; init; } = [];

    public RsaKeyData(RSAParameters p)
    {
        Modulus  = p.Modulus  ?? [];
        Exponent = p.Exponent ?? [];
        D        = p.D        ?? [];
        P        = p.P        ?? [];
        Q        = p.Q        ?? [];
        Dp       = p.DP       ?? [];
        Dq       = p.DQ       ?? [];
        InverseQ = p.InverseQ ?? [];
    }

    public RsaKeyData() { }

    public RSAParameters ToRsaParameters() =>
        new()
        {
            D = D, P = P, Q = Q, DP = Dp, DQ = Dq,
            InverseQ = InverseQ,
            Exponent = Exponent,
            Modulus = Modulus
        };

    public RSAParameters ToPublicRsaParameters() =>
        new()
        {
            Exponent = Exponent,
            Modulus = Modulus
        };
}
