using System.Security.Cryptography;
using System.Text;

public static class CryptoUtils
{
    public static (string hash, string salt) HashPassword(string password)
    {
        var saltBytes = new byte[128 / 8];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(saltBytes);
        var salt = Convert.ToBase64String(saltBytes);
        var rfc = new Rfc2898DeriveBytes(password, saltBytes, 10000, HashAlgorithmName.SHA256);
        var hash = Convert.ToBase64String(rfc.GetBytes(256 / 8));
        return (hash, salt);
    }

    public static bool VerifyPassword(string inputPass, string storedHash, string storedSalt)
    {
        var saltBytes = Convert.FromBase64String(storedSalt);
        var rfc = new Rfc2898DeriveBytes(inputPass, saltBytes, 10000, HashAlgorithmName.SHA256);
        var hash = Convert.ToBase64String(rfc.GetBytes(256 / 8));
        return hash == storedHash;
    }

    public static bool IsValidPassword(string password)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < 6) return false;
        bool hasDigit = false, hasLetter = false;
        foreach (char c in password)
        {
            if (char.IsDigit(c)) hasDigit = true;
            if (char.IsLetter(c)) hasLetter = true;
        }
        return hasDigit && hasLetter;
    }
}
