using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Data.Sqlite;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

// ==================== КОНФИГУРАЦИЯ ====================
var builder = WebApplication.CreateBuilder(args);

// JWT ключ
var jwtKey = Encoding.UTF8.GetBytes("super-secret-jwt-key-for-hill-cipher-2025");

// Настройка аутентификации
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(jwtKey)
        };
    });

builder.Services.AddAuthorization();
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowAll", policy =>
    {
        policy.AllowAnyOrigin()
              .AllowAnyMethod()
              .AllowAnyHeader();
    });
});

var app = builder.Build();
// ==================== ПОРЯДОК MIDDLEWARE ====================
app.UseCors("AllowAll");
app.UseAuthentication();
app.UseAuthorization();

// ==================== БАЗА ДАННЫХ ====================
const string DB_PATH = "data.db";

// Создаём таблицы при запуске
using (var connection = new SqliteConnection($"Data Source={DB_PATH}"))
{
    connection.Open();
    
    var cmd = connection.CreateCommand();
    cmd.CommandText = @"
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        
        CREATE TABLE IF NOT EXISTS cipher_history (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            operation TEXT NOT NULL,
            original_text TEXT NOT NULL,
            result_text TEXT NOT NULL,
            key_text TEXT NOT NULL,
            language TEXT DEFAULT 'en',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
    ";
    cmd.ExecuteNonQuery();
    
    // Проверяем, существует ли столбец language
    var checkCmd = connection.CreateCommand();
    checkCmd.CommandText = @"
        SELECT COUNT(*) FROM pragma_table_info('cipher_history') 
        WHERE name = 'language'";
    
    var columnExists = Convert.ToInt64(checkCmd.ExecuteScalar()) > 0;
    
    if (!columnExists)
    {
        var alterCmd = connection.CreateCommand();
        alterCmd.CommandText = "ALTER TABLE cipher_history ADD COLUMN language TEXT DEFAULT 'en'";
        alterCmd.ExecuteNonQuery();
        Console.WriteLine("✓ Добавлен столбец language в cipher_history");
    }
    
    connection.Close();
}

// ==================== ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ====================

// Хэширование пароля
string HashPassword(string password, out string salt)
{
    salt = Guid.NewGuid().ToString();
    using var sha256 = SHA256.Create();
    var saltedPassword = password + salt;
    var hashBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(saltedPassword));
    return Convert.ToBase64String(hashBytes);
}

// Проверка пароля
bool VerifyPassword(string password, string storedHash, string storedSalt)
{
    using var sha256 = SHA256.Create();
    var saltedPassword = password + storedSalt;
    var hashBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(saltedPassword));
    var hash = Convert.ToBase64String(hashBytes);
    return hash == storedHash;
}

// Генерация JWT токена
string GenerateToken(int userId, string username)
{
    var claims = new[]
    {
        new Claim("user_id", userId.ToString()),
        new Claim("username", username)
    };
    
    var credentials = new SigningCredentials(
        new SymmetricSecurityKey(jwtKey),
        SecurityAlgorithms.HmacSha256
    );
    
    var token = new JwtSecurityToken(
        claims: claims,
        expires: DateTime.UtcNow.AddDays(7),
        signingCredentials: credentials
    );
    
    return new JwtSecurityTokenHandler().WriteToken(token);
}

// Получение ID пользователя из токена
int? GetUserId(HttpContext context)
{
    var claim = context.User.FindFirst("user_id");
    if (claim == null || !int.TryParse(claim.Value, out var userId))
        return null;
    return userId;
}

// Проверка валидности пароля
bool IsValidPassword(string password)
{
    return !string.IsNullOrWhiteSpace(password) &&
           password.Length >= 6 &&
           password.Any(char.IsLetter) &&
           password.Any(char.IsDigit);
}

// Вспомогательная функция для вычисления НОД
int GCD(int a, int b)
{
    while (b != 0)
    {
        int temp = b;
        b = a % b;
        a = temp;
    }
    return a;
}

// ==================== ШИФР ХИЛЛА (АНГЛИЙСКИЙ) ====================

// Алфавит для шифра Хилла (только строчные английские буквы + пробел)
const string Alphabet = " abcdefghijklmnopqrstuvwxyz";
const int AlphabetSize = 27; // 26 букв + пробел

// Функция для получения индекса символа в алфавите
int GetCharIndex(char c)
{
    c = char.ToLower(c);
    if (c == ' ') return 0;
    if (c >= 'a' && c <= 'z') return c - 'a' + 1;
    return -1; // Символ не в алфавите
}

// Функция для получения символа по индексу
char GetCharFromIndex(int index)
{
    index = ((index % AlphabetSize) + AlphabetSize) % AlphabetSize; // Обработка отрицательных значений
    if (index == 0) return ' ';
    return (char)('a' + index - 1);
}

// Преобразование строкового ключа в матрицу 2x2
int[,] ParseKeyToMatrix(string key)
{
    // Убираем пробелы и приводим к нижнему регистру
    key = key.ToLower().Replace(" ", "");
    
    // Если ключ слишком короткий, дополняем
    while (key.Length < 4)
        key += "a";
    
    // Берем первые 4 символа
    key = key.Substring(0, 4);
    
    // Создаем матрицу 2x2
    int[,] matrix = new int[2, 2];
    
    for (int i = 0; i < 2; i++)
    {
        for (int j = 0; j < 2; j++)
        {
            int index = i * 2 + j;
            int charIndex = GetCharIndex(key[index]);
            // Если символ не в алфавите, используем 0
            matrix[i, j] = charIndex >= 0 ? charIndex : 0;
        }
    }
    
    return matrix;
}

// Вычисление определителя матрицы 2x2
int Determinant2x2(int[,] matrix)
{
    return matrix[0, 0] * matrix[1, 1] - matrix[0, 1] * matrix[1, 0];
}

// Нахождение обратного числа по модулю
int ModInverse(int a, int m)
{
    a = ((a % m) + m) % m;
    for (int x = 1; x < m; x++)
    {
        if ((a * x) % m == 1)
            return x;
    }
    return 1; // Если обратного нет, возвращаем 1
}

// Вычисление обратной матрицы 2x2 по модулю
int[,] InverseMatrix2x2(int[,] matrix, int mod)
{
    int det = Determinant2x2(matrix);
    det = ((det % mod) + mod) % mod;
    
    // Проверяем, что определитель обратим по модулю
    int detInv = ModInverse(det, mod);
    
    // Обратная матрица для 2x2: (1/det) * [[d, -b], [-c, a]]
    int[,] adjugate = new int[2, 2]
    {
        { matrix[1, 1], -matrix[0, 1] },
        { -matrix[1, 0], matrix[0, 0] }
    };
    
    // Умножаем присоединенную матрицу на обратный определитель по модулю
    int[,] inverse = new int[2, 2];
    for (int i = 0; i < 2; i++)
    {
        for (int j = 0; j < 2; j++)
        {
            inverse[i, j] = ((adjugate[i, j] % mod) + mod) % mod;
            inverse[i, j] = (inverse[i, j] * detInv) % mod;
        }
    }
    
    return inverse;
}

// Умножение матрицы 2x2 на вектор 2x1
int[] MultiplyMatrixVector(int[,] matrix, int[] vector, int mod)
{
    int[] result = new int[2];
    
    for (int i = 0; i < 2; i++)
    {
        result[i] = 0;
        for (int j = 0; j < 2; j++)
        {
            result[i] += matrix[i, j] * vector[j];
        }
        result[i] = ((result[i] % mod) + mod) % mod;
    }
    
    return result;
}

// Основная функция шифрования Хилла (английский)
string HillCipherEncrypt(string text, string key)
{
    if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(key))
        return text;
    
    text = text.ToLower();
    
    // Преобразуем ключ в матрицу
    int[,] keyMatrix = ParseKeyToMatrix(key);
    
    // Проверяем, что определитель обратим по модулю
    int det = Determinant2x2(keyMatrix);
    det = ((det % AlphabetSize) + AlphabetSize) % AlphabetSize;
    
    if (det == 0 || GCD(det, AlphabetSize) != 1)
    {
        // Если матрица необратима, добавляем 1 к первому элементу
        keyMatrix[0, 0] = (keyMatrix[0, 0] + 1) % AlphabetSize;
    }
    
    // Обрабатываем текст блоками по 2 символа
    StringBuilder result = new StringBuilder();
    
    // Добавляем символ-заполнитель, если длина текста нечетная
    if (text.Length % 2 != 0)
        text += " ";
    
    for (int i = 0; i < text.Length; i += 2)
    {
        // Создаем вектор из двух символов
        int[] vector = new int[2];
        vector[0] = GetCharIndex(text[i]);
        vector[1] = GetCharIndex(text[i + 1]);
        
        // Если символ не в алфавите, оставляем как есть
        if (vector[0] == -1 || vector[1] == -1)
        {
            result.Append(text[i]);
            if (i + 1 < text.Length)
                result.Append(text[i + 1]);
            continue;
        }
        
        // Умножаем вектор на матрицу ключа
        int[] encryptedVector = MultiplyMatrixVector(keyMatrix, vector, AlphabetSize);
        
        // Преобразуем обратно в символы
        result.Append(GetCharFromIndex(encryptedVector[0]));
        result.Append(GetCharFromIndex(encryptedVector[1]));
    }
    
    return result.ToString();
}

// Основная функция дешифрования Хилла (английский)
string HillCipherDecrypt(string text, string key)
{
    if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(key))
        return text;
    
    text = text.ToLower();
    
    // Преобразуем ключ в матрицу
    int[,] keyMatrix = ParseKeyToMatrix(key);
    
    // Вычисляем обратную матрицу
    int[,] inverseMatrix = InverseMatrix2x2(keyMatrix, AlphabetSize);
    
    // Обрабатываем текст блоками по 2 символа
    StringBuilder result = new StringBuilder();
    
    // Добавляем символ-заполнитель, если длина текста нечетная
    if (text.Length % 2 != 0)
        text += " ";
    
    for (int i = 0; i < text.Length; i += 2)
    {
        // Создаем вектор из двух символов
        int[] vector = new int[2];
        vector[0] = GetCharIndex(text[i]);
        vector[1] = GetCharIndex(text[i + 1]);
        
        // Если символ не в алфавите, оставляем как есть
        if (vector[0] == -1 || vector[1] == -1)
        {
            result.Append(text[i]);
            if (i + 1 < text.Length)
                result.Append(text[i + 1]);
            continue;
        }
        
        // Умножаем вектор на обратную матрицу
        int[] decryptedVector = MultiplyMatrixVector(inverseMatrix, vector, AlphabetSize);
        
        // Преобразуем обратно в символы
        result.Append(GetCharFromIndex(decryptedVector[0]));
        result.Append(GetCharFromIndex(decryptedVector[1]));
    }
    
    // Убираем возможные пробелы в конце, добавленные при шифровании
    return result.ToString().TrimEnd();
}

// ==================== ШИФР ХИЛЛА (РУССКИЙ) ====================

// Алфавит для русского языка (33 буквы + пробел = 34 символа)
const string RussianAlphabet = " абвгдеёжзийклмнопрстуфхцчшщъыьэюя";
const int RussianAlphabetSize = 34;

// Функция для получения индекса символа в русском алфавите
int GetCharIndexRu(char c)
{
    c = char.ToLower(c);
    if (c == ' ') return 0;
    
    // Маппинг русских букв
    return c switch
    {
        'а' => 1, 'б' => 2, 'в' => 3, 'г' => 4, 'д' => 5,
        'е' => 6, 'ё' => 7, 'ж' => 8, 'з' => 9, 'и' => 10,
        'й' => 11, 'к' => 12, 'л' => 13, 'м' => 14, 'н' => 15,
        'о' => 16, 'п' => 17, 'р' => 18, 'с' => 19, 'т' => 20,
        'у' => 21, 'ф' => 22, 'х' => 23, 'ц' => 24, 'ч' => 25,
        'ш' => 26, 'щ' => 27, 'ъ' => 28, 'ы' => 29, 'ь' => 30,
        'э' => 31, 'ю' => 32, 'я' => 33,
        _ => -1
    };
}

// Функция для получения русского символа по индексу
char GetCharFromIndexRu(int index)
{
    index = ((index % RussianAlphabetSize) + RussianAlphabetSize) % RussianAlphabetSize;
    
    if (index == 0) return ' ';
    
    return index switch
    {
        1 => 'а', 2 => 'б', 3 => 'в', 4 => 'г', 5 => 'д',
        6 => 'е', 7 => 'ё', 8 => 'ж', 9 => 'з', 10 => 'и',
        11 => 'й', 12 => 'к', 13 => 'л', 14 => 'м', 15 => 'н',
        16 => 'о', 17 => 'п', 18 => 'р', 19 => 'с', 20 => 'т',
        21 => 'у', 22 => 'ф', 23 => 'х', 24 => 'ц', 25 => 'ч',
        26 => 'ш', 27 => 'щ', 28 => 'ъ', 29 => 'ы', 30 => 'ь',
        31 => 'э', 32 => 'ю', 33 => 'я',
        _ => '?'
    };
}

// Преобразование строкового ключа в матрицу 2x2 для русского алфавита
int[,] ParseKeyToMatrixRu(string key)
{
    key = key.ToLower().Replace(" ", "");
    
    while (key.Length < 4)
        key += "а"; // Используем 'а' как заполнитель для русского
    
    key = key.Substring(0, 4);
    
    int[,] matrix = new int[2, 2];
    
    for (int i = 0; i < 2; i++)
    {
        for (int j = 0; j < 2; j++)
        {
            int index = i * 2 + j;
            int charIndex = GetCharIndexRu(key[index]);
            matrix[i, j] = charIndex >= 0 ? charIndex : 0;
        }
    }
    
    return matrix;
}

// Шифрование Хилла для русского языка
string HillCipherEncryptRu(string text, string key)
{
    if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(key))
        return text;
    
    text = text.ToLower();
    
    // Преобразуем ключ в матрицу
    int[,] keyMatrix = ParseKeyToMatrixRu(key);
    
    // Проверяем, что определитель обратим по модулю
    int det = Determinant2x2(keyMatrix);
    det = ((det % RussianAlphabetSize) + RussianAlphabetSize) % RussianAlphabetSize;
    
    if (det == 0 || GCD(det, RussianAlphabetSize) != 1)
    {
        keyMatrix[0, 0] = (keyMatrix[0, 0] + 1) % RussianAlphabetSize;
    }
    
    StringBuilder result = new StringBuilder();
    
    if (text.Length % 2 != 0)
        text += " ";
    
    for (int i = 0; i < text.Length; i += 2)
    {
        int[] vector = new int[2];
        vector[0] = GetCharIndexRu(text[i]);
        vector[1] = GetCharIndexRu(text[i + 1]);
        
        if (vector[0] == -1 || vector[1] == -1)
        {
            result.Append(text[i]);
            if (i + 1 < text.Length)
                result.Append(text[i + 1]);
            continue;
        }
        
        int[] encryptedVector = MultiplyMatrixVector(keyMatrix, vector, RussianAlphabetSize);
        
        result.Append(GetCharFromIndexRu(encryptedVector[0]));
        result.Append(GetCharFromIndexRu(encryptedVector[1]));
    }
    
    return result.ToString();
}

// Дешифрование Хилла для русского языка
string HillCipherDecryptRu(string text, string key)
{
    if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(key))
        return text;
    
    text = text.ToLower();
    
    int[,] keyMatrix = ParseKeyToMatrixRu(key);
    int[,] inverseMatrix = InverseMatrix2x2(keyMatrix, RussianAlphabetSize);
    
    StringBuilder result = new StringBuilder();
    
    if (text.Length % 2 != 0)
        text += " ";
    
    for (int i = 0; i < text.Length; i += 2)
    {
        int[] vector = new int[2];
        vector[0] = GetCharIndexRu(text[i]);
        vector[1] = GetCharIndexRu(text[i + 1]);
        
        if (vector[0] == -1 || vector[1] == -1)
        {
            result.Append(text[i]);
            if (i + 1 < text.Length)
                result.Append(text[i + 1]);
            continue;
        }
        
        int[] decryptedVector = MultiplyMatrixVector(inverseMatrix, vector, RussianAlphabetSize);
        
        result.Append(GetCharFromIndexRu(decryptedVector[0]));
        result.Append(GetCharFromIndexRu(decryptedVector[1]));
    }
    
    return result.ToString().TrimEnd();
}

// Универсальные функции с поддержкой языка
string HillCipherEncryptWithLanguage(string text, string key, string language)
{
    return language == "ru" 
        ? HillCipherEncryptRu(text, key) 
        : HillCipherEncrypt(text, key);
}

string HillCipherDecryptWithLanguage(string text, string key, string language)
{
    return language == "ru" 
        ? HillCipherDecryptRu(text, key) 
        : HillCipherDecrypt(text, key);
}

// ==================== API ЭНДПОИНТЫ ====================

// Тестовый endpoint
app.MapGet("/", () => "✅ Сервер Шифра Хилла работает! Версия 2.0 с русским языком и быстрым шифрованием");

// Регистрация
app.MapPost("/api/auth/register", async (HttpContext context) =>
{
    try
    {
        var request = await JsonSerializer.DeserializeAsync<RegisterRequest>(context.Request.Body);
        if (request == null || string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
            return Results.BadRequest("Логин и пароль обязательны");
        
        if (!IsValidPassword(request.Password))
            return Results.BadRequest("Пароль должен быть минимум 6 символов и содержать буквы и цифры");
        
        using var connection = new SqliteConnection($"Data Source={DB_PATH}");
        connection.Open();
        
        // Проверка существования пользователя
        var checkCmd = connection.CreateCommand();
        checkCmd.CommandText = "SELECT COUNT(*) FROM users WHERE username = @username";
        checkCmd.Parameters.AddWithValue("@username", request.Username);
        
        if (Convert.ToInt64(checkCmd.ExecuteScalar()) > 0)
        {
            connection.Close();
            return Results.BadRequest("Пользователь с таким логином уже существует");
        }
        
        // Создание пользователя
        var hash = HashPassword(request.Password, out var salt);
        
        var insertCmd = connection.CreateCommand();
        insertCmd.CommandText = "INSERT INTO users (username, password_hash, salt) VALUES (@username, @hash, @salt)";
        insertCmd.Parameters.AddWithValue("@username", request.Username);
        insertCmd.Parameters.AddWithValue("@hash", hash);
        insertCmd.Parameters.AddWithValue("@salt", salt);
        insertCmd.ExecuteNonQuery();
        
        connection.Close();
        return Results.Ok(new { message = "Регистрация успешна" });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Ошибка: {ex.Message}");
    }
});

// Вход
app.MapPost("/api/auth/login", async (HttpContext context) =>
{
    try
    {
        var request = await JsonSerializer.DeserializeAsync<LoginRequest>(context.Request.Body);
        if (request == null || string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
            return Results.BadRequest("Логин и пароль обязательны");
        
        using var connection = new SqliteConnection($"Data Source={DB_PATH}");
        connection.Open();
        
        var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT id, username, password_hash, salt FROM users WHERE username = @username";
        cmd.Parameters.AddWithValue("@username", request.Username);
        
        using var reader = cmd.ExecuteReader();
        if (!reader.Read())
        {
            connection.Close();
            return Results.Unauthorized();
        }
        
        var userId = reader.GetInt32(0);
        var username = reader.GetString(1);
        var storedHash = reader.GetString(2);
        var storedSalt = reader.GetString(3);
        
        connection.Close();
        
        if (!VerifyPassword(request.Password, storedHash, storedSalt))
            return Results.Unauthorized();
        
        var token = GenerateToken(userId, username);
        
        return Results.Ok(new
        {
            token,
            username,
            user_id = userId,
            message = "Вход выполнен успешно"
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Ошибка: {ex.Message}");
    }
});

// Проверка валидности токена (валидация авторизации)
app.MapGet("/api/auth/validate", (HttpContext context) =>
{
    var userId = GetUserId(context);
    if (userId == null)
        return Results.Unauthorized();

    var username = context.User.FindFirst("username")?.Value ?? "unknown";

    return Results.Ok(new
    {
        message = "Token is valid",
        user_id = userId,
        username = username
    });
}).RequireAuthorization();

// БЫСТРОЕ ШИФРОВАНИЕ БЕЗ АВТОРИЗАЦИИ
app.MapPost("/api/quick/encrypt", async (HttpContext context) =>
{
    try
    {
        var request = await JsonSerializer.DeserializeAsync<QuickCipherRequest>(context.Request.Body);
        if (request == null || string.IsNullOrWhiteSpace(request.Text) || string.IsNullOrWhiteSpace(request.Key))
            return Results.BadRequest("Текст и ключ обязательны");
        
        string encryptedText;
        
        // Выбор алгоритма в зависимости от языка
        if (request.Language == "ru")
        {
            encryptedText = HillCipherEncryptRu(request.Text, request.Key);
        }
        else // en по умолчанию
        {
            encryptedText = HillCipherEncrypt(request.Text, request.Key);
        }
        
        return Results.Ok(new
        {
            original = request.Text,
            result = encryptedText,
            key = request.Key,
            language = request.Language ?? "en",
            operation = "encrypt"
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Ошибка шифрования: {ex.Message}");
    }
});

// БЫСТРОЕ РАСШИФРОВАНИЕ БЕЗ АВТОРИЗАЦИИ
app.MapPost("/api/quick/decrypt", async (HttpContext context) =>
{
    try
    {
        var request = await JsonSerializer.DeserializeAsync<QuickCipherRequest>(context.Request.Body);
        if (request == null || string.IsNullOrWhiteSpace(request.Text) || string.IsNullOrWhiteSpace(request.Key))
            return Results.BadRequest("Текст и ключ обязательны");
        
        string decryptedText;
        
        // Выбор алгоритма в зависимости от языка
        if (request.Language == "ru")
        {
            decryptedText = HillCipherDecryptRu(request.Text, request.Key);
        }
        else // en по умолчанию
        {
            decryptedText = HillCipherDecrypt(request.Text, request.Key);
        }
        
        return Results.Ok(new
        {
            original = request.Text,
            result = decryptedText,
            key = request.Key,
            language = request.Language ?? "en",
            operation = "decrypt"
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Ошибка расшифрования: {ex.Message}");
    }
});

// Шифрование (с авторизацией, сохраняет в историю)
app.MapPost("/api/encrypt", async (HttpContext context) =>
{
    var userId = GetUserId(context);
    if (userId == null) return Results.Unauthorized();
    
    try
    {
        var request = await JsonSerializer.DeserializeAsync<CipherRequest>(context.Request.Body);
        if (request == null || string.IsNullOrWhiteSpace(request.Text) || string.IsNullOrWhiteSpace(request.Key))
            return Results.BadRequest("Текст и ключ обязательны");
        
        // Используем функцию с поддержкой языка
        var encryptedText = HillCipherEncryptWithLanguage(
            request.Text, 
            request.Key, 
            request.Language ?? "en"
        );
        
        // Сохраняем в историю
        using var connection = new SqliteConnection($"Data Source={DB_PATH}");
        await connection.OpenAsync();
        
        var cmd = connection.CreateCommand();
        cmd.CommandText = @"
            INSERT INTO cipher_history (id, user_id, operation, original_text, result_text, key_text, language)
            VALUES (@id, @user_id, @operation, @original, @result, @key, @language)";
        cmd.Parameters.AddWithValue("@id", Guid.NewGuid().ToString());
        cmd.Parameters.AddWithValue("@user_id", userId);
        cmd.Parameters.AddWithValue("@operation", "encrypt");
        cmd.Parameters.AddWithValue("@original", request.Text);
        cmd.Parameters.AddWithValue("@result", encryptedText);
        cmd.Parameters.AddWithValue("@key", request.Key);
        cmd.Parameters.AddWithValue("@language", request.Language ?? "en");
        await cmd.ExecuteNonQueryAsync();
        
        connection.Close();
        
        return Results.Ok(new
        {
            original = request.Text,
            result = encryptedText,
            key = request.Key,
            language = request.Language ?? "en",
            operation = "encrypt"
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Ошибка шифрования: {ex.Message}");
    }
}).RequireAuthorization();

// Расшифрование (с авторизацией, сохраняет в историю)
app.MapPost("/api/decrypt", async (HttpContext context) =>
{
    var userId = GetUserId(context);
    if (userId == null) return Results.Unauthorized();
    
    try
    {
        var request = await JsonSerializer.DeserializeAsync<CipherRequest>(context.Request.Body);
        if (request == null || string.IsNullOrWhiteSpace(request.Text) || string.IsNullOrWhiteSpace(request.Key))
            return Results.BadRequest("Текст и ключ обязательны");
        
        var decryptedText = HillCipherDecryptWithLanguage(request.Text, request.Key, request.Language ?? "en");
        
        // Сохраняем в историю
        using var connection = new SqliteConnection($"Data Source={DB_PATH}");
        await connection.OpenAsync();
        
        var cmd = connection.CreateCommand();
        cmd.CommandText = @"
            INSERT INTO cipher_history (id, user_id, operation, original_text, result_text, key_text, language)
            VALUES (@id, @user_id, @operation, @original, @result, @key, @language)";
        cmd.Parameters.AddWithValue("@id", Guid.NewGuid().ToString());
        cmd.Parameters.AddWithValue("@user_id", userId);
        cmd.Parameters.AddWithValue("@operation", "decrypt");
        cmd.Parameters.AddWithValue("@original", request.Text);
        cmd.Parameters.AddWithValue("@result", decryptedText);
        cmd.Parameters.AddWithValue("@key", request.Key);
        cmd.Parameters.AddWithValue("@language", request.Language ?? "en");
        await cmd.ExecuteNonQueryAsync();
        
        connection.Close();
        
        return Results.Ok(new
        {
            original = request.Text,
            result = decryptedText,
            key = request.Key,
            language = request.Language ?? "en",
            operation = "decrypt"
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Ошибка расшифрования: {ex.Message}");
    }
}).RequireAuthorization();

// История операций
app.MapGet("/api/history",  (HttpContext context) =>
{
    var userId = GetUserId(context);
    if (userId == null) return Results.Unauthorized();
    
    try
    {
        using var connection = new SqliteConnection($"Data Source={DB_PATH}");
        connection.Open();
        
        var cmd = connection.CreateCommand();
        cmd.CommandText = @"
            SELECT id, operation, original_text, result_text, key_text, language, created_at
            FROM cipher_history
            WHERE user_id = @user_id
            ORDER BY created_at DESC";
        cmd.Parameters.AddWithValue("@user_id", userId);
        
        var history = new List<HistoryItem>();
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            history.Add(new HistoryItem
            {
                Id = reader.GetString(0),
                Operation = reader.GetString(1),
                OriginalText = reader.GetString(2),
                ResultText = reader.GetString(3),
                Key = reader.GetString(4),
                Language = reader.GetString(5),
                CreatedAt = reader.GetDateTime(6)
            });
        }
        
        connection.Close();
        return Results.Ok(history);
    }
    catch (Exception ex)
    {
        return Results.Problem($"Ошибка загрузки истории: {ex.Message}");
    }
}).RequireAuthorization();

// Очистка истории
app.MapDelete("/api/history",(HttpContext context) =>
{
    var userId = GetUserId(context);
    if (userId == null) return Results.Unauthorized();
    
    try
    {
        using var connection = new SqliteConnection($"Data Source={DB_PATH}");
        connection.Open();
        
        var cmd = connection.CreateCommand();
        cmd.CommandText = "DELETE FROM cipher_history WHERE user_id = @user_id";
        cmd.Parameters.AddWithValue("@user_id", userId);
        var deletedCount = cmd.ExecuteNonQuery();
        
        connection.Close();
        
        return Results.Ok(new { message = $"Удалено записей: {deletedCount}" });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Ошибка очистки истории: {ex.Message}");
    }
}).RequireAuthorization();

// Смена пароля С ПРОВЕРКОЙ СТАРОГО ПАРОЛЯ
app.MapPost("/api/change-password", async (HttpContext context) =>
{
    var userId = GetUserId(context);
    if (userId == null) return Results.Unauthorized();
    
    try
    {
        var request = await JsonSerializer.DeserializeAsync<ChangePasswordRequest>(context.Request.Body);
        if (request == null || 
            string.IsNullOrWhiteSpace(request.OldPassword) || 
            string.IsNullOrWhiteSpace(request.NewPassword))
            return Results.BadRequest("Старый и новый пароль обязательны");
        
        if (request.OldPassword == request.NewPassword)
            return Results.BadRequest("Новый пароль должен отличаться от старого");
        
        if (!IsValidPassword(request.NewPassword))
            return Results.BadRequest("Пароль должен быть минимум 6 символов и содержать буквы и цифры");
        
        using var connection = new SqliteConnection($"Data Source={DB_PATH}");
        await connection.OpenAsync();
        
        // 1. Проверяем старый пароль
        var checkCmd = connection.CreateCommand();
        checkCmd.CommandText = "SELECT password_hash, salt FROM users WHERE id = @id";
        checkCmd.Parameters.AddWithValue("@id", userId);
        
        using var reader = await checkCmd.ExecuteReaderAsync();
        if (!reader.Read())
        {
            connection.Close();
            return Results.NotFound("Пользователь не найден");
        }
        
        var storedHash = reader.GetString(0);
        var storedSalt = reader.GetString(1);
        
        // Проверяем старый пароль
        if (!VerifyPassword(request.OldPassword, storedHash, storedSalt))
        {
            connection.Close();
            return Results.BadRequest("Неверный старый пароль");
        }
        
        // 2. Хэшируем новый пароль
        var newHash = HashPassword(request.NewPassword, out var newSalt);
        
        // 3. Обновляем пароль
        var updateCmd = connection.CreateCommand();
        updateCmd.CommandText = "UPDATE users SET password_hash = @hash, salt = @salt WHERE id = @id";
        updateCmd.Parameters.AddWithValue("@hash", newHash);
        updateCmd.Parameters.AddWithValue("@salt", newSalt);
        updateCmd.Parameters.AddWithValue("@id", userId);
        
        var updated = await updateCmd.ExecuteNonQueryAsync();
        
        connection.Close();
        
        if (updated == 0)
            return Results.NotFound("Пользователь не найден");
        
        return Results.Ok(new { 
            message = "Пароль успешно изменён",
            changed_at = DateTime.UtcNow
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Ошибка смены пароля: {ex.Message}");
    }
}).RequireAuthorization();

// Тестовая страница с быстрым шифром (для демонстрации)
app.MapGet("/api/quick/test", () =>
{
    var examples = new
    {
        quick_encryption = new
        {
            url = "POST /api/quick/encrypt",
            body = new { text = "привет мир", key = "ключ", language = "ru" },
            description = "Быстрое шифрование русского текста без авторизации"
        },
        quick_decryption = new
        {
            url = "POST /api/quick/decrypt",
            body = new { text = "зашифрованный текст", key = "ключ", language = "ru" },
            description = "Быстрое расшифрование без авторизации"
        },
        change_password = new
        {
            url = "POST /api/change-password",
            headers = new { Authorization = "Bearer <token>" },
            body = new { oldPassword = "старый123", newPassword = "новый456" },
            description = "Смена пароля с проверкой старого"
        }
    };
    
    return Results.Ok(examples);
});

// ==================== ЗАПУСК СЕРВЕРА ====================
app.Run();

// ==================== МОДЕЛИ ДАННЫХ ====================

public class RegisterRequest
{
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
}

public class LoginRequest
{
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
}

public class CipherRequest
{
    public string Text { get; set; } = "";
    public string Key { get; set; } = "";
    public string? Language { get; set; } = "en"; // "en" или "ru"
}

public class QuickCipherRequest
{
    public string Text { get; set; } = "";
    public string Key { get; set; } = "";
    public string? Language { get; set; } = "en"; // "en" или "ru"
}

public class ChangePasswordRequest
{
    public string OldPassword { get; set; } = "";
    public string NewPassword { get; set; } = "";
}

public class HistoryItem
{
    public string Id { get; set; } = "";
    public string Operation { get; set; } = "";
    public string OriginalText { get; set; } = "";
    public string ResultText { get; set; } = "";
    public string Key { get; set; } = "";
    public string Language { get; set; } = "en";
    public DateTime CreatedAt { get; set; }
}