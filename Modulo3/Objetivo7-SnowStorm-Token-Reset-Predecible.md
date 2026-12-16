# Módulo 3 · Objetivo 7 — Laboratorio "SnowStorm" (Toma de cuenta por token de reset predecible)

## Objetivo
En la red social **SnowStorm**, el usuario "Juan Pérez" molesta con indirectas. Hay que **cambiar su nombre a "Soy un idiota"** para obtener el hash. Mi usuario es `carlos.ruiz@hacklab.com` / `C4rl0s!Ru1z2024$`.

## La vulnerabilidad
El cambio de nombre (`POST /api/user/update/`) identifica al usuario **solo por la cookie de sesión** y no acepta ningún identificador de otro usuario (ni en body, ni query, ni path, ni headers). O sea: para cambiarle el nombre a Juan hay que **ser Juan**.

El camino es el **recupero de contraseña roto**: el enlace de recuperación (`/recovery/?t=<token>`) usa un **token predecible**. El token es `md5(n)` donde **`n` es un entero secuencial sin salt** que se incrementa en cada solicitud de recupero. Como es predecible, se puede **forjar el token de recuperación de cualquier usuario** y tomar su cuenta (CWE-640 *Weak Password Recovery Mechanism* + CWE-330 *Use of Insufficiently Random Values*; OWASP A07 *Identification and Authentication Failures*). Se suma una **exposición de datos** (CWE-200): `/api/posts/` devuelve el `author_email` de cada usuario, lo que permite obtener el mail de la víctima.

> Cómo se descubrió el patrón del token: creando una cuenta propia y pidiendo recuperos, se observa que el `t` del enlace son hashes MD5 de números correlativos. Crackeándolos se ven enteros consecutivos — por ejemplo `md5("1654")`, `md5("1655")`, `md5("1656")` — confirmando que el siguiente es `md5(n+1)`.

## Pasos

**1. Obtener el email de Juan.**
En las DevTools del navegador, el endpoint `GET /api/posts/` expone el `author_email` de cada publicación. Juan es **`juan.perez@hacklab.com`**.

![Email de Juan expuesto en /api/posts/ (DevTools)](images/snow-01-email-juan-devtools.png)

**2. Solicitar el recupero de contraseña de Juan.**
Cerrar sesión e ir a "¿Olvidaste tu contraseña?" (`/forgot/`), ingresando el mail de Juan. Esto dispara `POST /api/forgot/`, que genera un enlace de recuperación con el **próximo token** de la secuencia.

![Solicitud de recupero con el mail de Juan](images/snow-02-forgot-juan.png)

**3. Generar el token del próximo número de la secuencia.**
Habiendo verificado que los tokens son `md5` de números correlativos (1654, 1655, 1656…), se calcula el `md5` del **siguiente número** (`1657`) con una herramienta externa:
`md5("1657")` = `a40511cad8383e5ae8ddd8b855d135da`.

![Generación del MD5 del próximo número de secuencia](images/snow-03-md5-siguiente-numero.png)

**4. Usar el token forjado en el enlace de recuperación.**
Se navega a `/recovery/?t=a40511cad8383e5ae8ddd8b855d135da` (el token forjado). El servidor **acepta el token** y muestra el formulario "Nueva clave / Repetir nueva clave". Se setea una contraseña nueva para la cuenta de Juan.

![Formulario de nueva clave con el token forjado de Juan](images/snow-04-recovery-token-forjado.png)

**5. Iniciar sesión como Juan.**
Con la contraseña recién puesta, se entra a `/login/` como **`juan.perez@hacklab.com`**. Toma de cuenta completa.

![Login como Juan con la contraseña nueva](images/snow-05-login-juan.png)

**6. Cambiar el nombre de Juan.**
Ya como Juan, en `/profile/` se cambia **Nombre** y **Apellido** a **"Soy un idiota"** y se actualiza el perfil. Con el nombre de Juan en "Soy un idiota", el laboratorio entrega el hash del desafío.

![Perfil de Juan con el nombre cambiado a "Soy un idiota"](images/snow-06-perfil-nombre.png)

## Causa raíz y mitigación
| | |
|---|---|
| **Causa 1 — Token de reset predecible** | El token de recuperación es `md5(entero_secuencial)` sin salt ni aleatoriedad. Conociendo un token (o el patrón) se predice el de cualquier usuario → toma de cuenta. |
| **Causa 2 — Exposición de email** | `/api/posts/` devuelve `author_email`, dando la lista de correos de las víctimas. El `/forgot/` además enumera usuarios ("Usuario no existente" vs "Enlace enviado"). |
| **Fix** | **(a)** Generar el token con un CSPRNG (p. ej. `secrets.token_urlsafe(32)`), de **un solo uso** y con **expiración corta**; nunca derivarlo de un contador ni de datos del usuario. **(b)** Guardar en la base solo el **hash** del token y compararlo en tiempo constante. **(c)** No exponer emails en las APIs públicas (devolver solo el nombre a mostrar). **(d)** Respuesta **genérica** en `/forgot/` ("si el mail existe, enviamos un enlace") para no enumerar usuarios. **(e)** Invalidar sesiones y pedir reautenticación tras el cambio de clave. |

## Resumen de la cadena
`/api/posts/` filtra el mail de Juan → el token de `/recovery/` es `md5(n)` con `n` secuencial → se forja el token de Juan (`md5(1657)`) → se resetea su clave → login como Juan → `/profile/` cambia el nombre a **"Soy un idiota"** → se obtiene el hash.

### Nota adicional (hallazgo secundario)
Durante el análisis se detectó además un **XSS almacenado**: el feed renderiza `${post.text}`, `${comment.text}` y `${post.author}` con `innerHTML` sin sanitizar, y el backend guarda el HTML crudo. No fue necesario para resolver el objetivo (requeriría que la víctima renderice el feed), pero es una vulnerabilidad real a reportar: se corrige escapando toda salida (textContent / autoescape de plantillas) y agregando una CSP.
