using System.Security.Cryptography;

namespace SSHExplorer.Core;

/// <summary>Things newer .NET has built in that .NET Framework 4.8 lacks.</summary>
public static partial class Compat
{
    public static byte[] Sha256(byte[] data)
    {
        using var sha = SHA256.Create();
        return sha.ComputeHash(data);
    }

    public static byte[] Random(int count)
    {
        var bytes = new byte[count];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(bytes);
        return bytes;
    }

    public static string Hex(byte[] data) => BitConverter.ToString(data).Replace("-", "");

    public static void Replace(string source, string destination)
    {
        if (File.Exists(destination)) File.Replace(source, destination, null);
        else File.Move(source, destination);
    }

    /// <summary>AES-256-GCM. Output is nonce (12), tag (16), ciphertext.</summary>
    public static byte[] GcmSeal(byte[] key, byte[] plain)
    {
        var nonce = Random(12);
        var cipher = Gcm(true, key, nonce);
        var output = new byte[cipher.GetOutputSize(plain.Length)];
        var n = cipher.ProcessBytes(plain, 0, plain.Length, output, 0);
        cipher.DoFinal(output, n);
        // BouncyCastle puts the tag last; keep the nonce-tag-ciphertext layout.
        return nonce.Concat(output.Skip(plain.Length)).Concat(output.Take(plain.Length)).ToArray();
    }

    public static byte[] GcmOpen(byte[] key, byte[] blob)
    {
        if (blob.Length < 28) throw new CryptographicException("Truncated data.");
        var input = blob.Skip(28).Concat(blob.Skip(12).Take(16)).ToArray();
        var cipher = Gcm(false, key, blob.Take(12).ToArray());
        var output = new byte[cipher.GetOutputSize(input.Length)];
        try
        {
            var n = cipher.ProcessBytes(input, 0, input.Length, output, 0);
            cipher.DoFinal(output, n);
        }
        catch (Org.BouncyCastle.Crypto.InvalidCipherTextException e) { throw new CryptographicException("Decryption failed.", e); }
        return output;
    }

    static Org.BouncyCastle.Crypto.Modes.GcmBlockCipher Gcm(bool encrypt, byte[] key, byte[] nonce)
    {
        var cipher = new Org.BouncyCastle.Crypto.Modes.GcmBlockCipher(new Org.BouncyCastle.Crypto.Engines.AesEngine());
        cipher.Init(encrypt, new Org.BouncyCastle.Crypto.Parameters.AeadParameters(
            new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key), 128, nonce));
        return cipher;
    }
}

public static partial class Compat
{
    public static bool StartsWith(this string s, char c) => s.Length > 0 && s[0] == c;
    public static bool EndsWith(this string s, char c) => s.Length > 0 && s[s.Length - 1] == c;
    public static string[] Split(this string s, char separator, StringSplitOptions options) => s.Split(new[] { separator }, options);
    public static void Deconstruct<TKey, TValue>(this KeyValuePair<TKey, TValue> pair, out TKey key, out TValue value) =>
        (key, value) = (pair.Key, pair.Value);
    public static IEnumerable<string> Order(this IEnumerable<string> items) => items.OrderBy(i => i, StringComparer.Ordinal);
    public static int Clamp(int value, int min, int max) => Math.Min(Math.Max(value, min), max);
    public static bool IsAsciiLetter(char c) => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z';
}