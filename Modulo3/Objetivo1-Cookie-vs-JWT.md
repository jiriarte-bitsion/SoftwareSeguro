# Módulo 3 · Objetivo 1 — Mantenimiento de sesión: ¿cookie o JWT?

## Proyecto
**IPJ 2.0** (`ipj2-analisis`) — backend .NET 10 (C#).

## Respuesta corta
Usa **las dos cosas, combinadas**: la credencial de sesión es un **JWT**, pero **no viaja en el header `Authorization`, sino dentro de una cookie** `__Host-ipj-sesion`. O sea:
- **La cookie** es el transporte → aporta los *flags* de seguridad.
- **El JWT** es el contenido → aporta los *datos* (claims) y la firma.

Además, cada petición **revalida la sesión contra la base** (fila del servidor), así que no es un JWT "stateless" puro: el cierre de sesión y la revocación tienen efecto inmediato.

---

## 1. La cookie y sus flags

Archivo `Ipj.Api/Configuracion/CookieDeSesion.cs`:

```csharp
private static CookieOptions Opciones(DateTimeOffset? expiracion) => new()
{
    Secure   = true,
    Path     = "/",
    Domain   = null,
    HttpOnly = true,
    SameSite = SameSiteMode.Lax,
    Expires  = expiracion,
    IsEssential = true
};
// Nombre de la cookie:
public const string Nombre = "__Host-ipj-sesion";
```

| Flag | Valor | Qué aporta |
|---|---|---|
| **Prefijo `__Host-`** | en el nombre | El navegador **rechaza** la cookie si no es `Secure`, si declara `Domain`, o si su `Path` no es `/`. Garantiza que es de este origen exacto y que ningún subdominio del dominio provincial (`cba.gov.ar`) pueda plantarla o pisarla. |
| **`HttpOnly`** | `true` | El JavaScript de la página **no puede leer** la cookie (`document.cookie`). Mitiga el robo de sesión por XSS. |
| **`Secure`** | `true` | Solo se envía por **HTTPS**. (Obligatorio por el prefijo `__Host-`.) |
| **`SameSite`** | `Lax` | No se manda en peticiones *cross-site* de terceros (mitiga CSRF), pero sí en la navegación de nivel superior desde el mismo sitio. Se eligió `Lax` y no `Strict` para que el pasamano desde el portal vigente no muestre la sesión vacía al llegar desde un correo o buscador. |
| **`Path`** | `/` | Válida para todo el sitio. (Obligatorio por `__Host-`.) |
| **`Domain`** | `null` (sin atributo) | No se comparte con subdominios. (Obligatorio por `__Host-`.) |
| **`Expires`** | vencimiento de la sesión | Cookie **persistente con vencimiento explícito**, no "de sesión del navegador": que no sobreviva a la sesión que respalda. |
| **`IsEssential`** | `true` | Exenta del consentimiento de cookies (es imprescindible para operar). |

Detalle de diseño: la credencial **solo** se lee de la cookie, nunca del header `Authorization` — aceptarla por header reabriría la puerta que la cookie `__Host-` + `HttpOnly` cierra.

---

## 2. El JWT y sus datos

La cookie transporta un **JWT firmado con HMAC-SHA256** (clave simétrica, porque el mismo sistema emite y valida). Archivo `Ipj.Infraestructura/Seguridad/EmisorTokenJwt.cs`.

### Claims que lleva

| Claim (nombre) | Contenido | Siempre / condicional |
|---|---|---|
| `nameid` (NameIdentifier) | **CUIL** de la persona | Siempre |
| `name` (Name) | **Nombre completo** | Siempre |
| `sid` | **Identificador de la sesión** (GUID) | Siempre |
| `jti` | **Identificador de la credencial** (GUID) | Siempre |
| `contexto` | Contexto de la sesión (ciudadano / gestión) | Siempre |
| `pertenencia` | Una por área, con forma `AREA:ROL+OTORGADA-QUITADA` (rol del agente por área y sus ajustes) | Solo agentes (0..n; vacío para el ciudadano) |
| `representado` | CUIL del representado **activo** | Solo si opera por representación |
| `representado_nombre` | Nombre del representado activo | Junto con `representado` |
| `representado_disponible` | Cada representado entre los que puede elegir, forma `CUIL:NOMBRE` | 0..n (vacío para la mayoría) |

> No hay claim de **rol** plano: el rol único de la persona dejó de existir. Lo que puede un ciudadano lo fija su `contexto`; lo que puede un agente sale de sus `pertenencia`.

### Campos estándar del token (registered claims)

| Campo | Valor |
|---|---|
| `iss` (Issuer) | Emisor configurado del sistema |
| `aud` (Audience) | Audiencia configurada |
| `iat` / `nbf` | Momento de la última renovación de la sesión |
| `exp` | Vencimiento de la sesión |
| firma | **HMAC-SHA256** con clave simétrica (de configuración, no en el código) |

### Qué se valida en cada petición

Archivo `Ipj.Infraestructura/Seguridad/ParametrosDeToken.cs`:

```csharp
ValidateIssuer = true,            // iss == emisor configurado
ValidateAudience = true,          // aud == audiencia configurada
ValidateIssuerSigningKey = true,  // firma HMAC-SHA256 correcta
ValidateLifetime = true,
ClockSkew = TimeSpan.Zero,        // sin tolerancia: "vencido" es vencido (el default son 5 min)
```

Y, **además de la firma**, en `OnTokenValidated` se consulta la **fila de la sesión** en la base por `sid` + `jti`: si la sesión fue cerrada o revocada, se rechaza aunque el JWT siga firmado y vigente. Por eso logout, revocación y rotación tienen efecto real.

---

## 3. Resumen

| | |
|---|---|
| **Mecanismo** | JWT **dentro de** cookie (`__Host-ipj-sesion`) |
| **Flags de la cookie** | `__Host-` + `HttpOnly` + `Secure` + `SameSite=Lax` + `Path=/` + sin `Domain` + `Expires` + `IsEssential` |
| **Firma del JWT** | HMAC-SHA256 (clave simétrica) |
| **Datos del JWT** | CUIL, nombre, `sid`, `jti`, contexto, pertenencias por área, representado activo y disponibles; `iss`/`aud`/`iat`/`nbf`/`exp` |
| **Extra** | Revalidación de la sesión contra la base en cada request (no es JWT stateless puro) |

Es una configuración sólida: combina lo mejor de la cookie (HttpOnly + `__Host-` + SameSite contra XSS/CSRF/fijación) con un JWT firmado y acotado, y le suma verificación de estado en servidor para que cerrar sesión cierre de verdad.
