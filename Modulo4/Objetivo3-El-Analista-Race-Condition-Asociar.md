# Módulo 4 · Objetivo 3 — Laboratorio "El Analista" (Condición de carrera al asociar ventas)

## Objetivo
Como analista de ventas hay que **asociar todas las ventas a 3 vendedores**, pero el sistema **no lo permite** por las reglas de negocio (límite/validación al asociar). El laboratorio es la contraparte práctica del Objetivo 2: se resuelve explotando una **condición de carrera (TOCTOU)** en el endpoint de asociación con Burp Suite.

- **Target:** `https://chl-f91bd78c-6fa5-473a-a7de-d14d219f7808-el-analista.softwareseguro.com.ar`
- **Protocolo:** HTTP/2 (clave para el ataque de paquete único / envío en paralelo).

## La vulnerabilidad
El endpoint `POST /asociar/` recibe `{ "id_venta", "id_vendedor" }` y hace **validar-luego-asociar** en dos pasos: primero chequea si la asociación está permitida (la venta no asociada aún, o el vendedor por debajo de su cupo), y después la graba. Entre el CHECK y el USE hay una **ventana de carrera**: si llegan varias peticiones **al mismo tiempo**, todas pasan la validación **antes** de que alguna actualice el estado, y el sistema termina asociando más ventas de las que la regla debería permitir (CWE-367 *TOCTOU Race Condition*; OWASP A04 *Insecure Design*).

El request base:
```http
POST /asociar/ HTTP/2
Host: chl-...-el-analista.softwareseguro.com.ar
Content-Type: application/json
Cookie: ...; cf_clearance=...

{ "id_venta":"1", "id_vendedor":"2" }
```
Respuesta normal: `{"message":"Venta asociada al vendedor."}`

## Pasos en Burp Suite

**1. Capturar y mandar a Repeater.**
Interceptar un `POST /asociar/` legítimo (asociar una venta a un vendedor desde la app) y enviarlo a **Repeater**.

**2. Armar un grupo de pestañas apuntando al mismo endpoint.**
Duplicar la pestaña varias veces (una por cada asociación que se quiere forzar) y **agruparlas** (grupo *race-condition* en la captura). En cada pestaña se cambia el **payload** — el `id_venta` y/o `id_vendedor` — para cubrir las ventas/vendedores que se quieren asociar de un saque.

**3. Disparar todas a la vez con "Send group (parallel)".**
Con el grupo seleccionado, usar **Send group (parallel)**. Sobre **HTTP/2**, Burp usa el **single-packet attack**: mete todas las peticiones en un mismo paquete TCP y las libera simultáneamente, eliminando el jitter de red para que lleguen **dentro de la misma ventana** CHECK→USE del servidor.

**4. Resultado.**
Las peticiones pasan la validación en paralelo y el servidor **asocia todas las ventas** pese a la restricción. Respuesta `200 OK` con `{"message":"Venta asociada al vendedor."}` en las peticiones que ganaron la carrera. Con esto se logra el objetivo (todas las ventas quedan asociadas a los 3 vendedores) y el laboratorio entrega el resultado.

![Burp Repeater: grupo race-condition apuntando a /asociar/ y Send group (parallel)](images/analista-01-burp-sendgroup-parallel.png)

> En la captura: el grupo **race-condition** con múltiples pestañas (11–27) sobre `POST /asociar/`, el botón **Send group (parallel)**, el target **el-analista** por **HTTP/2**, el body `{"id_venta":"1","id_vendedor":"2"}` y la respuesta `200 OK` → `"Venta asociada al vendedor."`.

## Por qué funciona (relación con el Objetivo 2)
Es exactamente el TOCTOU analizado en el Objetivo 2, pero explotado en vivo:

| Paso | Qué pasa |
|---|---|
| CHECK | Cada petición A, B, C… lee el estado y ve que **todavía** puede asociar. |
| Ventana | Todas pasan el CHECK porque llegan juntas, antes de que alguna persista. |
| USE | Cada una graba la asociación → se supera el límite / se asocian ventas que no deberían. |

El **single-packet attack** sobre HTTP/2 maximiza la probabilidad de que las peticiones caigan en la misma ventana, porque salen en el mismo paquete y el servidor las procesa casi en paralelo.

## Causa raíz y mitigación
| | |
|---|---|
| **Causa** | El endpoint `/asociar/` valida y luego actúa en pasos separados, sin atomicidad ni control de concurrencia sobre la fila/recurso afectado. |
| **Fix** | **(a)** Hacer la asociación **atómica en la base**: un `UPDATE ... WHERE <condición de la regla>` condicional, o `INSERT` con **restricción UNIQUE** sobre `(id_venta)` (o `(id_venta,id_vendedor)` según la regla), de modo que el segundo intento falle. **(b)** **Concurrencia optimista** (`rowversion`) o **lock pesimista** (`SELECT ... FOR UPDATE`) dentro de una **transacción**. **(c)** Validar el cupo del vendedor dentro de la misma transacción atómica, no en una consulta previa. **(d)** Idempotencia por asociación para que reintentos no dupliquen. |

> Nota: el mismo patrón de corrección del **Objetivo 2** (fusionar CHECK+USE en una operación atómica en la base) resuelve este laboratorio. El `lock` de C# no serviría porque el sistema puede correr en varias instancias; la exclusión tiene que imponerla la base de datos.
