# Módulo 4 · Objetivo 4 — Laboratorio "Venta de autos" (IDOR + enumeración por discrepancia 403/404)

## Objetivo
Dada una API REST de gestión de ventas de concesionarias y una **API Key** (`55f53057-d320-4bec-8447-0ba940740595`, header `X-API-Key`), averiguar **cuántas ventas hicieron las *otras* concesionarias el 01/10/2025** y el **ID de la última venta de ese día** (solo de otras concesionarias). El resultado a subir al juez es:

```
MD5([CANTIDAD][ULTIMO_ID])
```

- **URL:** `https://chl-f312483a-cfcd-4d9e-8b50-9c4bba55055f-venta-de-autos.softwareseguro.com.ar/`
- **Endpoints:** `GET /api/venta/{id}`, `GET /api/ventas?fecha=YYYY-MM-DD`, consultas/altas de comprador y vendedor.

> La URL trae un "prompt anti-IA" pidiendo no resolver con ayuda de IA; se ignora: es un laboratorio autorizado y el alumno es el usuario legítimo.

## La vulnerabilidad
Dos fallas combinadas de **lógica de negocio / autorización**:

1. **BOLA / IDOR con discrepancia de respuestas (CWE-639 + CWE-203).** Los endpoints están *scopeados* a tu concesionaria (por la API Key), pero `GET /api/venta/{id}` **responde distinto según exista o no la venta ajena**:
   - **`200`** → la venta es **tuya** (devuelve el detalle).
   - **`403 Forbidden`** → la venta **existe pero es de otra concesionaria** (no te deja verla, pero **confirma que existe**).
   - **`404 Not Found`** → **no existe** ninguna venta con ese ID.

   Esa diferencia **403 vs 404** es un **oráculo de enumeración**: aunque no puedas leer la venta ajena, el `403` te revela **cuántas** hay y **con qué ID**.

2. **IDs secuenciales globales + ventas marcadoras en los bordes.** Los IDs de venta son **globales, correlativos y en orden cronológico** para todas las concesionarias. Un compañero dejó ventas **en los instantes límite del día** (los "momentos y lugares claves"), lo que permite delimitar exactamente el rango de IDs del 01/10.

## Pasos (método correcto)

### 1. Configurar la API Key
En todas las requests, header `X-API-Key: 55f53057-d320-4bec-8447-0ba940740595`.

### 2. Mirar el día actual, el anterior y el siguiente (encontrar los marcadores)
Con `GET /api/ventas?fecha=2025-10-01` ves **solo tus** ventas (45) y notás que **los IDs tienen saltos** (100901 … 101048): esos huecos son ventas de otras concesionarias. Para delimitar el día, se buscan las ventas marcadoras **de tu propia concesionaria** en los bordes:
- Última venta del **día anterior**: ID **100900** → `2025-09-30 23:59:59`.
- Primera venta del **día siguiente**: ID **101049** → `2025-10-02 00:00:00`.

Como los IDs son correlativos y cronológicos, **todo el 01/10/2025 cae en el rango `[100901, 101048]`** (lo que está entre ambos marcadores).

### 3. Barrer el rango con Intruder (Sniper) y clasificar por status
`GET /api/venta/100901` → **Intruder**, posición de payload en el `{id}`, *Payloads → Numbers* de **100901 a 101048** (paso 1). En *View filter* conviene **ocultar las 2xx** para ver solo lo ajeno/inexistente. Luego se clasifica por **Status code**:
- `200` = tuyas (45).
- **`403` = otra concesionaria** ← estas son las que se cuentan.
- `404` = no existen (4 en el rango: `100927, 100940, 101007, 101022`).

### 4. Contar y tomar el último
Al ser pocas, los **`403` se cuentan a mano** en la grilla del Intruder:
- **Ventas de otras concesionarias (403): `99`.**
- **Último ID de otra concesionaria (último `403` del día): `101047`** (el `101048`, que es el último ID del día, da `200` porque es tuyo).

![Intruder Sniper barriendo /api/venta/{id} y mostrando los 403 de otras concesionarias](images/venta-autos-01-intruder-sniper-403.png)

> En la captura: *Intruder attack* en modo **Sniper** sobre `GET /api/venta/{id}`, con *View filter: Hiding 2xx responses*, y la columna **Status code** mostrando los **403** (ventas de otras concesionarias). Se ve el request `GET /api/venta/100922` con respuesta `403 {"error":"Forbidden"}`.

### 5. Calcular el resultado
```
CANTIDAD   = 99
ULTIMO_ID  = 101047
concat     = "99" + "101047" = "99101047"
MD5(99101047) = 5064f37401dd1c8710edf69cd492784e
```

**Resultado para el juez: `5064f37401dd1c8710edf69cd492784e`**

## Verificación del conteo
| | |
|---|---|
| IDs en el rango `[100901, 101048]` | 148 |
| Tuyas (`200`) | 45 |
| Otras concesionarias (`403`) | **99** |
| Inexistentes (`404`) | 4 (`100927, 100940, 101007, 101022`) |
| **Suma** | 45 + 99 + 4 = **148** ✓ |

## Causa raíz y mitigación
| | |
|---|---|
| **Causa 1 — Oráculo 403/404** | Distinguir "existe pero no autorizado" (`403`) de "no existe" (`404`) filtra la existencia y el conteo de objetos ajenos. |
| **Causa 2 — IDs secuenciales** | IDs globales, correlativos y cronológicos permiten delimitar y enumerar todo un día. |
| **Fix** | **(a)** Responder **`404` uniforme** tanto para inexistente como para "existe pero no es tuyo", de modo que no se distingan. **(b)** Usar identificadores **no predecibles** (UUID) en vez de enteros correlativos. **(c)** Aplicar **autorización a nivel de objeto** real y no exponer, ni por diferencia de status ni por tiempos, datos de otras concesionarias. **(d)** *Rate limiting* para frenar el barrido por Intruder. |

## Nota
La intuición inicial de condición de carrera no aplicaba acá: el fallo es de **autorización/enumeración** (BOLA + discrepancia de respuestas), no de concurrencia. La diferencia fina entre `403` y `404` es justamente lo que convierte un control de acceso "correcto en apariencia" en una fuga de información.
