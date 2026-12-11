# Módulo 3 · Objetivo 6 — Laboratorio "Consulta de multas" (Escalamiento de privilegios por JWT)

## Objetivo
Ignacio no quiere pagar sus multas. Con su cuenta (`ignacio_123@yopmail.com` / `12345678`) hay que **volverse administrador** para poder "pagar" las multas que debe. Pista del enunciado: el admin es `administrador_multas@yopmail.com`.

## La vulnerabilidad
El mantenimiento de sesión usa un **JWT firmado con HS256** (clave simétrica), y la autorización se decide por el claim **`email`** del token. El problema es doble:

1. **La clave de firma está filtrada.** El endpoint `GET /jsonp/?callback=procesarDatos` devuelve la configuración de Django **incluyendo el `SECRET_KEY`**, que es la misma clave con la que se firma el JWT.
2. **El JWT es manipulable.** Como el token es simétrico (HS256) y conozco la clave, puedo **re-firmar** un token con el `email` del administrador y el servidor lo acepta como válido.

Resultado: cualquier usuario autenticado puede forjarse un token de administrador. Es una combinación de **exposición de secreto** (CWE-200 / "secrets in config") + **firma JWT con clave débil/conocida** (CWE-347, *Improper Verification of Cryptographic Signature* en la práctica) que desemboca en **escalamiento vertical de privilegios** (OWASP A01: *Broken Access Control* y A07: *Identification and Authentication Failures*).

## Pasos

**1. Capturar el JWT que devuelve el login.**
El login (`POST /login/`, campos `usuario` / `clave`) **devuelve el JWT en el cuerpo de la respuesta**, dentro de `datos` (además de setearlo como cookie `auth` HttpOnly).

![El login devuelve el JWT en datos](images/multas-01-login-jwt.png)

**2. Decodificar el JWT.**
En la pestaña **JSON Web Token** del Inspector de Burp se ve la estructura:
- Header: `{"typ":"JWT","alg":"HS256"}` → firma **simétrica**.
- Payload: `{"user_id":1,"username":"ignacio_123@yopmail.com","exp":...,"email":"ignacio_123@yopmail.com","orig_iat":...}`.

El claim que define la identidad/privilegio es `email` (y `username`).

![JWT decodificado: HS256 y claim email](images/multas-02-jwt-decodificado.png)

**3. Encontrar la clave de firma filtrada.**
`GET /jsonp/?callback=procesarDatos` expone la config de Django con el `SECRET_KEY`:

```
procesarDatos({..., "SECRET_KEY": "123456@pz*+2p(e10(n7891"})
```

Ese `SECRET_KEY` es la clave HMAC del JWT. (Verificación: re-firmando el payload original de Ignacio con esta clave se reproduce **exactamente** la firma original → confirma que es la clave de firma.)

![/jsonp/ filtra el SECRET_KEY de Django](images/multas-03-secretkey-filtrada.png)

**4. Cargar la clave en JWT Editor (clave simétrica).**
En Burp → **JWT Editor → Keys → New Symmetric Key**. La clave hay que darla en formato JWK, con el `SECRET_KEY` codificado en **base64url** en el campo `k`:

```json
{"kty":"oct","kid":"leaked","k":"MTIzNDU2QHB6KisycChlMTAobjc4OTE"}
```

(`MTIzNDU2QHB6KisycChlMTAobjc4OTE` = `123456@pz*+2p(e10(n7891` en base64url.)

![Creación de la clave simétrica en JWT Editor](images/multas-04-clave-simetrica.png)

**5. Forjar el token de administrador.**
En una request autenticada en **Repeater** (que lleva el JWT en la cookie `auth`), abrir la pestaña **JSON Web Token** del panel **Request** (editable, a diferencia de la del Response), y en el **Payload** cambiar:
- `email` → `administrador_multas@yopmail.com`
- `username` → `administrador_multas@yopmail.com`

Luego **Sign** → elegir la clave simétrica `leaked` → *"Don't modify header"* (sigue siendo HS256). JWT Editor re-firma el token con la clave filtrada y lo reemplaza en la request.

![Payload editado al email del admin y firmado](images/multas-05-jwt-forjado.png)

**6. Resultado.**
Al enviar la request con el token forjado, el servidor responde como **administrador**:

> **SOS ADMINISTRADOR. SUPERASTE EL DESAFÍO. CÓDIGO: `e470ca488c867e223fb`**

![Respuesta: SOS ADMINISTRADOR + código del desafío](images/multas-06-resultado-flag.png)

## Causa raíz y mitigación
| | |
|---|---|
| **Causa 1 — Secreto expuesto** | `GET /jsonp/?callback=procesarDatos` publica el `SECRET_KEY` (y toda la config) sin autenticación. Nunca se deben exponer secretos en respuestas; menos aún por un endpoint JSONP abierto. |
| **Causa 2 — Confianza ciega en el JWT** | La autorización se basa en un claim (`email`) de un token **simétrico**; quien tenga la clave puede forjar cualquier identidad. Encima la clave es débil y filtrada. |
| **Fix** | **(a)** Quitar el endpoint que filtra la config / no devolver nunca `SECRET_KEY` ni settings sensibles. **(b)** Rotar el `SECRET_KEY` (ya está comprometido) y guardarlo fuera del código (variables de entorno / secret manager). **(c)** Usar una clave larga y aleatoria. **(d)** Para tokens entre servicios con validación en terceros, preferir **firma asimétrica (RS256/ES256)**: el validador solo tiene la clave pública y no puede forjar. **(e)** No derivar privilegios de un claim editable: resolver el rol/permiso **en el servidor** a partir del `user_id` autenticado contra la base, no del `email` que viene en el token. **(f)** Fijar `exp` corto y revalidar la sesión contra el servidor. |

## Resumen de la cadena
`SECRET_KEY` filtrado por `/jsonp/` → el JWT es HS256 con esa misma clave → forjo un token con `email` del admin y lo firmo con la clave filtrada → **escalamiento a administrador** → código del desafío: `e470ca488c867e223fb`.
