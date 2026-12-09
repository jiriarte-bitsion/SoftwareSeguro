# Módulo 3 · Objetivo 2 — Defensa frente a fuerza bruta

**Caso:** IPJ 2.0 (`ipj2-analisis`).

Aclaración importante: en ipj2 **la autenticación (usuario/clave) la hace CIDI**, no la app. O sea, la fuerza bruta clásica contra contraseñas se defiende en CIDI; ipj2 igual tiene superficie propia (API del portal, enumeración de legajos) que protejo con los mismos criterios. Respondo con eso en mente.

## 1. ¿Limitar intentos fallidos? ¿Cómo y por cuánto?
Sí. Límite por intento fallido con **backoff progresivo** (cada falla tarda más) y un tope por ventana (ej. 5–10 fallos / 15 min). No bloqueo para siempre: throttling temporal de minutos. En ipj2 ya hay **rate limiting por actor** en la superficie expuesta.

## 2. ¿Bloquear cuenta, IP u otra cosa?
Ni bloqueo duro de cuenta (es un DoS servido) ni solo IP (se rota fácil). Mezclo: **throttling por IP + contador por cuenta + step-up (CAPTCHA/2FA)**. El bloqueo duro queda para patrones claros y es temporal.

## 3. ¿Cómo detectar intentos distribuidos desde varias IP?
No mirando solo la IP. Cuento fallos **por cuenta** (no por IP), más detección de anomalías: muchas cuentas distintas desde un rango, velocidad inusual, y **alerta por ráfaga de rechazos** (en ipj2, la alerta por ráfaga de `403/404`). Lo global se ve en el agregado, no IP por IP.

## 4. ¿CAPTCHA? ¿Cuándo?
Sí, pero **no desde el primer intento** (molesta al usuario legítimo). Risk-based: aparece como **step-up después de N fallos** o ante señales raras (IP nueva, velocidad alta).

## 5. ¿Cómo evito que me bloqueen la cuenta de otro a propósito?
Clave: **no bloquear la cuenta por fallos**. Uso throttling + CAPTCHA/2FA en vez de lockout, así el atacante no puede dejar afuera a nadie tirando claves malas. Si hay lock, que sea sobre el intento/IP, corto y reversible, no sobre la persona.

## 6. ¿Qué registro para detectar y analizar?
Evento de seguridad por cada rechazo: **timestamp, identificador (CUIL), IP, user-agent, método, ruta, motivo clasificado y correlación**. **Nunca la clave ni el token.** En ipj2 eso va a la tabla de seguridad de **12 meses** (`T_LOGS_SEGURIDAD`), que es justo lo que alimenta las alertas.

## 7. ¿Extra para recuperar contraseña?
Mismos límites de tasa, y además: **respuesta neutra** (no decir si el mail existe → no filtra cuentas), **token de un solo uso y vencimiento corto**, 2FO/2FA si está, y **aviso al dueño** de la cuenta ante cada intento/cambio. En ipj2 la recuperación la maneja CIDI, con piso de **nivel de cuenta** exigido por la app para operar.
