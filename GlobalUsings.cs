using Xunit;

namespace WebApplication1.Tests
{
    public class CryptoUtilsTests
    {
        [Fact]
        public void HashPassword_GeneratesDifferentSalt()
        {
            var (hash1, salt1) = CryptoUtils.HashPassword("password123");
            var (hash2, salt2) = CryptoUtils.HashPassword("password123");

            Assert.NotEqual(salt1, salt2);
            Assert.NotEqual(hash1, hash2);
        }

        [Fact]
        public void VerifyPassword_ReturnsTrueForCorrectPassword()
        {
            var (hash, salt) = CryptoUtils.HashPassword("SecurePass123");

            bool result = CryptoUtils.VerifyPassword("SecurePass123", hash, salt);

            Assert.True(result);
        }

        [Fact]
        public void VerifyPassword_ReturnsFalseForWrongPassword()
        {
            var (hash, salt) = CryptoUtils.HashPassword("SecurePass123");

            bool result = CryptoUtils.VerifyPassword("WrongPass", hash, salt);

            Assert.False(result);
        }

        [Fact]
        public void IsValidPassword_ReturnsTrueForValidPassword()
        {
            Assert.True(CryptoUtils.IsValidPassword("abc123"));
            Assert.True(CryptoUtils.IsValidPassword("123abc"));
        }

        [Fact]
        public void IsValidPassword_ReturnsFalseForInvalidPassword()
        {
            Assert.False(CryptoUtils.IsValidPassword("abc"));      // нет цифр
            Assert.False(CryptoUtils.IsValidPassword("123456"));   // нет букв
            Assert.False(CryptoUtils.IsValidPassword("ab1"));      // < 6 символов
            Assert.False(CryptoUtils.IsValidPassword(""));         // пусто
            Assert.False(CryptoUtils.IsValidPassword("     "));    // пробелы
        }
    }
}