# Módulo 3 · Objetivo 3 — Fuerza bruta sobre el segundo factor (OTP)

## 1. La vulnerabilidad
`verify-otp` **no limita los intentos**: no hay contador de fallos, ni bloqueo, ni vencimiento del OTP, y el código no se invalida al fallar. Con las credenciales ya robadas, el atacante pega a `verify-otp` cuantas veces quiera hasta acertar. Suma: OTP de **solo 4 dígitos**, guardado en claro (`PhoneNumber`), sin un solo uso ni expiración.

## 2. Combinaciones del OTP
4 dígitos (`0000`–`9999`) → **10⁴ = 10.000** combinaciones.

## 3. Tiempo a 10 req/s
10.000 / 10 = **1.000 s ≈ 16 min 40 s** probar todas (peor caso). En promedio se acierta a la mitad: **~500 s ≈ 8 min**. O sea, se rompe solo.

## 4. Código corregido (limitar intentos fallidos)
Agrego: **contador de intentos con bloqueo**, **vencimiento del OTP**, **un solo uso** (se invalida al acertar o al llegar al tope), comparación en **tiempo constante**, OTP más largo y respuestas neutras. Guardo el estado del OTP en cache (en prod, cache distribuida) y no en el usuario.

```csharp
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Caching.Memory;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private const int MaxIntentos = 5;
    private static readonly TimeSpan Vigencia = TimeSpan.FromMinutes(5);

    private readonly UserManager<IdentityUser> _userManager;
    private readonly IJwtService _jwtService;
    private readonly IEmailService _emailService;
    private readonly IMemoryCache _cache;

    public AuthController(
        UserManager<IdentityUser> userManager,
        IJwtService jwtService,
        IEmailService emailService,
        IMemoryCache cache)
    {
        _userManager = userManager;
        _jwtService = jwtService;
        _emailService = emailService;
        _cache = cache;
    }

    private sealed class EstadoOtp
    {
        public required byte[] Hash { get; init; }
        public DateTimeOffset Vence { get; init; }
        public int Intentos { get; set; }
    }

    private static string Clave(string email) => $"otp:{email.ToLowerInvariant()}";

    private static byte[] Hash(string codigo) =>
        SHA256.HashData(Encoding.UTF8.GetBytes(codigo));

    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginRequest request)
    {
        var user = await _userManager.FindByEmailAsync(request.Email);
        if (user is null || !await _userManager.CheckPasswordAsync(user, request.Password))
            return Unauthorized();

        // OTP de 6 dígitos, aleatorio criptográfico
        var otp = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");

        // Se guarda hasheado, con vencimiento y contador en cero. Reemplaza cualquier OTP previo.
        _cache.Set(Clave(user.Email!),
            new EstadoOtp { Hash = Hash(otp), Vence = DateTimeOffset.UtcNow.Add(Vigencia), Intentos = 0 },
            Vigencia);

        await _emailService.SendAsync(user.Email!, otp);

        return Ok(new { message = "Se envió un código de verificación", requiresTwoFactor = true });
    }

    [HttpPost("verify-otp")]
    public async Task<IActionResult> VerifyOtp(VerifyOtpRequest request)
    {
        var user = await _userManager.FindByEmailAsync(request.Email);
        if (user is null)
            return Unauthorized();

        var clave = Clave(user.Email!);

        // Sin OTP vigente (no pidió, venció o se agotó): respuesta neutra.
        if (!_cache.TryGetValue(clave, out EstadoOtp? estado) || estado is null
            || estado.Vence < DateTimeOffset.UtcNow)
            return Unauthorized("Código inválido o expirado");

        // Tope de intentos: se invalida el OTP y se corta.
        if (estado.Intentos >= MaxIntentos)
        {
            _cache.Remove(clave);
            return Unauthorized("Código inválido o expirado");
        }

        // Comparación en tiempo constante.
        var ok = CryptographicOperations.FixedTimeEquals(estado.Hash, Hash(request.Code));

        if (!ok)
        {
            estado.Intentos++;
            if (estado.Intentos >= MaxIntentos)
                _cache.Remove(clave); // quemado: hay que pedir uno nuevo
            return Unauthorized("Código incorrecto");
        }

        // Acierto: un solo uso → se consume.
        _cache.Remove(clave);

        var token = _jwtService.GenerateToken(user);
        return Ok(new { access_token = token });
    }
}

public class LoginRequest
{
    public string Email { get; set; } = "";
    public string Password { get; set; } = "";
}

public class VerifyOtpRequest
{
    public string Email { get; set; } = "";
    public string Code { get; set; } = "";
}
```

Con esto, 5 intentos y el código se quema: el espacio efectivo pasa de 10.000 a 5 pruebas por OTP. Encima vence a los 5 min y es de un solo uso.

## 5. Protecciones adicionales contra automatización
- **Rate limiting** por cuenta **y** por IP en `verify-otp` (y en `login`), con backoff.
- **OTP más largo** (6+ dígitos) y de **vida corta** (ya en el código).
- **CAPTCHA / step-up** tras N fallos o ante señales raras (IP nueva, velocidad alta).
- **Avisar al dueño** de la cuenta ante fallos repetidos del 2FA.
- **TOTP** (app autenticadora) en vez de OTP por mail cuando se pueda: no viaja y rota solo.
- **Log de seguridad**: email, IP, UA, resultado y motivo — nunca el OTP ni la clave — para alertar por ráfagas.
