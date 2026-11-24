# Módulo 1 · Objetivo 1 — Mapeo de Arquitectura Lógica (ASP.NET Core)

> **Escenario de referencia:** SPA en Angular/React → Web API ASP.NET Core (Kestrel) detrás de un proxy inverso (IIS / Nginx / Azure App Service) → SQL Server vía Entity Framework Core.
> Proyecto de ejemplo equivalente a `dotnet new angular` / `dotnet new webapi` + EF Core. No contiene información de proyectos reales.

Los diagramas están escritos en **Mermaid**, que se renderiza directamente en GitHub, GitLab, Azure DevOps y VS Code (vista previa de Markdown). También pueden importarse en draw.io (*Organizar → Insertar → Avanzado → Mermaid*).

---

## 1. Vista general: el viaje de un dato

Ejemplo concreto: el usuario completa el formulario **"Nuevo cliente"** y presiona *Guardar*.

```mermaid
flowchart LR
    subgraph CLIENTE["🖥️ Navegador del usuario (zona no confiable)"]
        U([Usuario]) --> SPA["SPA Angular/React<br/>Formulario + validación UX"]
        SPA --> HC["HttpClient / fetch<br/>+ interceptor: Authorization: Bearer JWT"]
    end

    HC == "① HTTPS (TLS 1.2/1.3)<br/>Internet" ==> PX

    subgraph BORDE["🌐 Borde / DMZ"]
        PX["Proxy inverso<br/>IIS · Nginx · Azure App Service Front-End<br/>🔒 TERMINA TLS"]
    end

    PX -- "② HTTP plano o HTTPS (re-cifrado)<br/>red interna<br/>+ X-Forwarded-For / -Proto / -Host" --> K

    subgraph APP["⚙️ Servidor de aplicación"]
        K["Kestrel"] --> MW["Pipeline de middleware<br/>(ver sección 2)"]
        MW --> CT["Controller / Minimal API<br/>Model binding + validación"]
        CT --> SV["Servicio de dominio<br/>reglas de negocio"]
        SV --> EF["DbContext (EF Core)<br/>consultas parametrizadas"]
    end

    EF == "③ TDS sobre TLS<br/>Encrypt=True; TrustServerCertificate=False" ==> DB

    subgraph DATOS["🗄️ Capa de datos"]
        DB[("SQL Server")]
    end

    DB -. "filas" .-> EF
    CT -. "201 Created + JSON (DTO)" .-> K
    K -. "respuesta" .-> PX
    PX -. "HTTPS + HSTS" .-> SPA
```

### Paso a paso

| # | Tramo | Qué pasa con el dato | Control de seguridad clave |
|---|-------|----------------------|-----------------------------|
| 1 | Usuario → SPA | El usuario tipea los datos; Angular/React los valida (formato, obligatorios). | Validación en cliente = **solo UX**, no es control de seguridad. |
| 2 | SPA → HttpClient | Se serializa a JSON y un *interceptor* agrega el `Authorization: Bearer <JWT>`. | Token en memoria (no `localStorage` si se puede evitar); `withCredentials` sólo si se usan cookies. |
| 3 | Navegador → Proxy | Handshake TLS, la petición viaja cifrada por Internet. | **TLS ①**, certificado válido, HSTS. |
| 4 | Proxy | Descifra (termina TLS), aplica reglas (WAF, límites de tamaño), agrega `X-Forwarded-*` y reenvía. | Punto de terminación TLS. |
| 5 | Proxy → Kestrel | Petición por red interna. | **Tramo ②**: ver sección 4. |
| 6 | Kestrel → Middleware | La petición recorre el pipeline en el orden registrado. | Forwarded headers, HSTS, redirección HTTPS, CORS, AuthN, AuthZ. |
| 7 | Endpoint | *Model binding* a un DTO, `[ApiController]` valida `ModelState` → 400 si es inválido. | Validación en servidor (la real), DTOs para evitar *over-posting*. |
| 8 | Servicio | Reglas de negocio, autorización a nivel de recurso (¿este usuario puede tocar este registro?). | Control de acceso por objeto (evita IDOR). |
| 9 | EF Core → SQL Server | `SaveChangesAsync()` genera `INSERT` **parametrizado** y lo envía por TDS. | Parámetros (anti SQL Injection), **TLS ③**, usuario de BD con mínimo privilegio. |
| 10 | Vuelta | SQL devuelve la clave generada → la API responde `201 Created` con un DTO → proxy re-cifra → SPA actualiza la vista. | No devolver entidades completas ni stack traces. |

---

## 2. Pipeline de middleware de ASP.NET Core

### Diagrama

```mermaid
flowchart TB
    IN([Petición entrante desde Kestrel]) --> FH
    FH["1 · UseForwardedHeaders<br/>Reescribe Scheme / RemoteIp / Host<br/>desde X-Forwarded-*"] --> EX
    EX["2 · UseExceptionHandler (prod)<br/>atrapa todo lo que falle más abajo"] --> HS
    HS["3 · UseHsts (prod)<br/>agrega Strict-Transport-Security"] --> HR
    HR["4 · UseHttpsRedirection<br/>http → 307/308 a https"] --> SF
    SF["5 · UseStaticFiles<br/>(sirve la SPA; corta aquí si es un archivo)"] --> RT
    RT["6 · UseRouting<br/>selecciona el endpoint"] --> CO
    CO["7 · UseCors<br/>política de orígenes"] --> AN
    AN["8 · UseAuthentication<br/>valida JWT → HttpContext.User"] --> AZ
    AZ["9 · UseAuthorization<br/>aplica [Authorize] / políticas"] --> RL
    RL["10 · UseRateLimiter (opcional)"] --> EP
    EP["11 · MapControllers / MapFallbackToFile<br/>ejecuta el endpoint"]

    EP -. "la respuesta recorre el pipeline<br/>en orden inverso" .-> IN
```

### `Program.cs` de referencia

```csharp
var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    // Confiar SOLO en el proxy real (IP o red interna)
    o.KnownProxies.Add(IPAddress.Parse("10.0.0.10"));
    o.ForwardLimit = 1;
});

builder.Services.AddDbContext<AppDbContext>(o =>
    o.UseSqlServer(builder.Configuration.GetConnectionString("Default")));
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
builder.Services.AddAuthorization();
builder.Services.AddCors(o => o.AddPolicy("spa", p =>
    p.WithOrigins("https://app.ejemplo.com").AllowAnyHeader().AllowAnyMethod()));
builder.Services.AddControllers();

var app = builder.Build();

app.UseForwardedHeaders();              // 1. SIEMPRE primero
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/error");  // 2.
    app.UseHsts();                      // 3.
}
app.UseHttpsRedirection();              // 4.
app.UseStaticFiles();                   // 5.
app.UseRouting();                       // 6.
app.UseCors("spa");                     // 7.
app.UseAuthentication();                // 8.
app.UseAuthorization();                 // 9.

app.MapControllers().RequireAuthorization();
app.MapFallbackToFile("index.html");
app.Run();
```

### ¿Por qué importa el orden?

El pipeline es una **cadena de delegados**: cada middleware decide si llama al siguiente (`next()`) o *cortocircuita* la petición. La petición baja en el orden de registro y la respuesta sube en orden inverso. Por eso el orden **define la seguridad**:

| Si el orden está mal… | Consecuencia |
|---|---|
| `UseForwardedHeaders` después de `UseHttpsRedirection`/`UseHsts`/`UseAuthentication` | Esos middlewares ven `Request.Scheme = "http"` y la IP del proxy: **bucle infinito de redirecciones**, HSTS no se emite (sólo se envía en respuestas HTTPS), *redirect URIs* de OAuth/OIDC generados con `http://`, logs y rate limiting con la IP equivocada. |
| `UseAuthorization` antes de `UseAuthentication` | Se evalúa `[Authorize]` con un `User` todavía anónimo → todo da 401, o peor, políticas personalizadas que deciden con un principal vacío. |
| `UseAuthentication`/`UseAuthorization` antes de `UseRouting` | La autorización no conoce el endpoint ni su metadata (`[Authorize]`, `[AllowAnonymous]`), por lo que no puede aplicarla correctamente. |
| `UseCors` después de `UseAuthorization` | Los *preflight* `OPTIONS` (sin token) son rechazados con 401 y el navegador bloquea la SPA; o se "arregla" abriendo de más. |
| `UseExceptionHandler` registrado al final | No envuelve a los middlewares anteriores: una excepción expone la página de error por defecto / detalles internos. |
| `UseStaticFiles` después de `UseAuthorization` | Los archivos estáticos pasan por autorización (rompe la SPA) — o, al revés, si se quiere proteger archivos, ponerlos antes los deja **públicos**. Es una decisión consciente. |

---

## 3. ¿Dónde ocurre la protección HTTPS y dónde termina el TLS?

```mermaid
sequenceDiagram
    autonumber
    participant B as Navegador (SPA)
    participant P as Proxy inverso<br/>(IIS / Nginx / App Service FE)
    participant K as Kestrel + ASP.NET Core
    participant S as SQL Server

    Note over B,P: 🔒 Tramo ① — TLS público (cert. del dominio)
    B->>P: POST https://app.ejemplo.com/api/clientes
    Note over P: TLS TERMINA AQUÍ<br/>(se descifra la petición)
    Note over P,K: ⚠️ Tramo ② — red interna<br/>HTTP plano (típico) o HTTPS re-cifrado
    P->>K: POST http://10.0.0.20:5000/api/clientes<br/>X-Forwarded-Proto: https<br/>X-Forwarded-For: 203.0.113.7
    K->>K: UseForwardedHeaders → Scheme=https, RemoteIp=203.0.113.7
    Note over K,S: 🔒 Tramo ③ — TDS sobre TLS (Encrypt=True)
    K->>S: INSERT parametrizado (EF Core)
    S-->>K: Id generado
    K-->>P: 201 Created (+ HSTS)
    P-->>B: 201 Created (cifrado TLS)
```

### Escenarios de terminación TLS

| Escenario | Dónde termina el TLS | Tramo ② (proxy → app) |
|---|---|---|
| **Kestrel expuesto directamente** (edge server) | En **Kestrel** (certificado configurado en `Kestrel:Endpoints`). | No existe: TLS extremo a extremo hasta el proceso. `ForwardedHeaders` **no** debe usarse. |
| **Nginx (Linux)** | En **Nginx** (`listen 443 ssl`). | Normalmente `proxy_pass http://localhost:5000` → HTTP plano. Puede re-cifrarse con `proxy_pass https://…`. |
| **IIS + ASP.NET Core Module, *in-process*** (default) | En **IIS (HTTP.sys)**. | No hay Kestrel ni salto de red: la app corre dentro de `w3wp.exe` (IIS HTTP Server). |
| **IIS + ANCM, *out-of-process*** | En **IIS**. | IIS → Kestrel por `http://localhost:{puerto}`. ANCM + `UseIISIntegration` configuran los forwarded headers automáticamente. |
| **Azure App Service** | En los **front-ends de App Service** (balanceador ARR), fuera de tu instancia. | Front-end → worker por HTTP dentro de la red de Azure; llega `X-Forwarded-Proto`. En Linux/contenedores se habilita `ASPNETCORE_FORWARDEDHEADERS_ENABLED=true`. Se fuerza HTTPS con *HTTPS Only* en el portal. |

**Conclusión:** la protección HTTPS que ve el usuario cubre el tramo **navegador → primer equipo que tiene el certificado**. Todo lo que está detrás de ese punto es responsabilidad de la arquitectura interna (re-cifrado, aislamiento de red), y la conexión a la base es **otro canal TLS independiente** que hay que configurar explícitamente.

`UseHttpsRedirection` y `UseHsts` actúan en la capa de aplicación: aseguran que el **cliente** use HTTPS, pero no cifran nada por sí mismos. HSTS además no se aplica a `localhost` y sólo se emite sobre respuestas HTTPS (de ahí la importancia de que la app "sepa" que la petición original fue HTTPS).

---

## 4. Riesgo del tramo proxy → Kestrel en HTTP plano y rol de `ForwardedHeaders`

### Riesgos

1. **Confidencialidad e integridad en la red interna.** Después del proxy, JWT, cookies de sesión, credenciales y datos personales viajan **en claro**. Cualquiera con acceso a ese segmento (otro servidor comprometido, un contenedor vecino, un *port mirror*, un insider) puede **sniffear** tokens y reutilizarlos, o hacer **MITM** y modificar peticiones/respuestas. Rompe el principio de *Zero Trust* ("la red interna no es confiable").
2. **Acceso directo que salta al proxy.** Si Kestrel escucha en `0.0.0.0:5000` y es alcanzable, un atacante puede pegarle directo por HTTP, evitando el WAF, los límites y el TLS del proxy.
3. **La app pierde contexto (sin `ForwardedHeaders`).** Kestrel ve `http` y la IP del proxy:
   - `UseHttpsRedirection` redirige a https → el proxy vuelve a mandar http → **bucle infinito**.
   - `Request.IsHttps == false` → no se emite HSTS; cookies con `CookieSecurePolicy.SameAsRequest` salen **sin flag `Secure`**.
   - URLs absolutas, `Location` headers y *redirect_uri* de OpenID Connect se generan con `http://` (fallos de login o downgrade).
   - `RemoteIpAddress` = IP del proxy → auditoría, rate limiting y listas de IP permitidas **inútiles**.
4. **Spoofing de cabeceras (si `ForwardedHeaders` se configura mal).** Si la app confía en cualquier `X-Forwarded-For`, un atacante envía `X-Forwarded-For: 127.0.0.1` y evade restricciones por IP o falsea los logs.

### ¿Para qué sirve el middleware `ForwardedHeaders`?

El proxy informa la petición **original** en cabeceras estándar:

| Cabecera | Propiedad que actualiza el middleware |
|---|---|
| `X-Forwarded-Proto` | `HttpContext.Request.Scheme` (`https`) |
| `X-Forwarded-For` | `HttpContext.Connection.RemoteIpAddress` (IP real del cliente) |
| `X-Forwarded-Host` | `HttpContext.Request.Host` (opcional, requiere `AllowedHosts`) |

`UseForwardedHeaders()` lee esas cabeceras **sólo si la petición viene de un proxy conocido** (`KnownProxies` / `KnownNetworks`; por defecto únicamente loopback) y respetando `ForwardLimit`. Así el resto del pipeline (HSTS, redirección HTTPS, autenticación, CORS, logs) toma decisiones con la información correcta. **No cifra el tramo**: corrige el contexto, no la confidencialidad.

### Mitigaciones recomendadas

- `app.UseForwardedHeaders()` **primero** en el pipeline, con `KnownProxies`/`KnownNetworks` restringidos a la IP real del proxy; nunca limpiar esas listas para "aceptar todo".
- Kestrel escuchando sólo en `localhost` o en una red privada aislada (NSG/firewall), no accesible desde afuera.
- Para datos sensibles: **re-cifrar** proxy → Kestrel (HTTPS con certificado interno) o mTLS; en Azure, VNet Integration / Private Endpoints.
- Cookies con `CookieSecurePolicy.Always` y `HttpOnly`/`SameSite`.
- Conexión a SQL Server con `Encrypt=True;TrustServerCertificate=False` (default en `Microsoft.Data.SqlClient` 4+) y un usuario de BD con mínimo privilegio.

---

## Referencias

- [Middleware de ASP.NET Core](https://learn.microsoft.com/es-es/aspnet/core/fundamentals/middleware/)
- [Configurar ASP.NET Core para trabajar con servidores proxy y equilibradores de carga](https://learn.microsoft.com/es-es/aspnet/core/host-and-deploy/proxy-load-balancer)
- [Exigir HTTPS en ASP.NET Core](https://learn.microsoft.com/es-es/aspnet/core/security/enforcing-ssl)
