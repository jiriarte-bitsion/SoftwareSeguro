# Módulo 1 · Objetivo 2 — Laboratorios prácticos (Software Seguro)

> **Entorno de laboratorio autorizado.** Los ejercicios *Aldeas Inseguras*, *Aldeas Inseguras V2* y *Ventas* son retos de la plataforma Software Seguro provistos por el curso de ciberseguridad para practicar la identificación y explotación de vulnerabilidades en un ambiente controlado. No se atacan sistemas de terceros.
>
> **Herramientas:** navegador + DevTools, Burp Suite Community Edition (Proxy, Repeater, Intruder).

---

## Vulnerabilidad común a los tres retos: IDOR / Broken Access Control

Los tres laboratorios comparten la misma falla de fondo:

- **OWASP Top 10 2021 → A01: Broken Access Control**, en su variante **IDOR (Insecure Direct Object Reference)**.
- El servidor **confía en un identificador que viaja desde el cliente** (`id_jugador_origen`, el UUID de origen, el id de venta) y **no valida que ese identificador pertenezca al usuario autenticado** (el de la sesión).
- Resultado: un atacante puede **actuar en nombre de otro jugador/cuenta** simplemente cambiando ese valor en la petición antes de que llegue al servidor.

La regla de oro violada: **el servidor nunca debe deducir "quién hace la acción" de un dato controlable por el cliente**; debe tomarlo de la sesión (cookie/JWT) y recién después autorizar la operación sobre el recurso solicitado.

---

## 1. Aldeas Inseguras ✅ Resuelto

### Objetivo
Pedro necesita **≥ 5000 de oro** para comprar una aldea más segura. Hay que conseguir ese oro.

### Reglas relevantes
- Cada jugador tiene 3 recursos: oro, plata, bronce. **Solo se puede enviar oro.**
- Cada aldea puede **recibir** oro una vez por día, pero puede **enviar** las veces que quiera.
- Al cerrar sesión se resetean los datos.

### Pasos realizados

**1. Reconocimiento con DevTools.**
Inspeccionando el formulario *"Enviar mercancía"* se ve que el `<select>` de aldea destino contiene `<option>` cuyos `value` son **ids numéricos de jugadores** (p. ej. `10178` = Alfonzo, `1901` = Juana, `22358` = Santiago), no nombres. Además, el formulario incluye un campo **oculto** `id_jugador_origen` con el id del propio jugador (`32568` en el momento de la captura).

![Formulario de envío y DevTools mostrando los ids de jugador y el campo oculto id_jugador_origen](images/aldeas-v1-01-previo.webp)

**2. Captura de una petición legítima.**
Se envía **1 de oro** a cualquier aldea y se intercepta el `POST` con el Proxy de Burp. El cuerpo confirma la hipótesis: la operación se define por tres parámetros controlables por el cliente.

```
POST /src/ctl/enviar_mercancia.ctl.php HTTP/2
Content-Type: application/x-www-form-urlencoded

id_jugador_origen=22358&select_jugador_destino=10178&txt_cantidad=2520
```

**3. Identificación de la falla (IDOR).**
El parámetro `id_jugador_origen` **viaja desde el cliente** y el backend lo usa como "de quién sale el oro" **sin comprobar que sea el jugador de la sesión**. Es decir: puedo poner como *origen* el id de **cualquier otra aldea** y como *destino* la de Pedro, forzando una transferencia que no me correspondía autorizar.

**4. Explotación con el Repeater.**
Se manda la petición al Repeater y se arma el payload malicioso:
- `id_jugador_origen` = id de una aldea víctima (la que tiene oro),
- `select_jugador_destino` = id de Pedro,
- `txt_cantidad` = el oro disponible de la víctima.

Repitiendo con distintos orígenes se drena el oro de las demás aldeas hacia Pedro.

![Petición en el Repeater de Burp Suite con los parámetros origen/destino/cantidad modificados](images/aldeas-v1-02-repeater.png)

**5. Resultado.**
El oro de Pedro supera los 5000 requeridos y el laboratorio entrega el código de desafío.

![Pantalla final: recursos de Pedro aumentados y mensaje "Has superado el desafío" con el código](images/aldeas-v1-03-resultado.webp)

**Código obtenido:** `4ddbc953186051c75`

### Causa raíz y mitigación
| | |
|---|---|
| **Causa** | El backend toma el origen de un campo del formulario en lugar de la identidad de la sesión. |
| **Fix** | Derivar el jugador origen **del lado del servidor** desde la cookie/sesión (`$_SESSION['id_jugador']`), ignorar cualquier `id_jugador_origen` del cliente, y validar saldo y pertenencia del recurso antes de transferir. Aplicar la regla "recibir 1 vez/día" en servidor. |

---

## 2. Aldeas Inseguras V2 ✅ Resuelto

### Objetivo
Pedro necesita **34.000 de oro, 38.000 de plata y 56.000 de bronce**.

### Diferencias respecto de V1
- Los ids de jugador ya no son numéricos sino **UUIDs** (ej. `39bffa01f5b07b2a651fe9d973492e46`), pero siguen **expuestos en el HTML** (`value` de los `<option>`).
- La petición **suma el tipo de recurso**: el cuerpo lleva `id_jugador_origen`, `select_jugador_destino`, `txt_cantidad` y `tipo_recurso` (oro/plata/bronce).
- **Reglas:** el oro solo puede **recibirse una vez por día** por aldea; la plata y el bronce no tienen límite.

### Pasos realizados

La vulnerabilidad es la misma de V1 (IDOR en `id_jugador_origen`), pero con muchas aldeas, por lo que se resolvió automatizando con el **Intruder de Burp Suite**. Las listas de UUIDs de origen y destino se obtuvieron con un pequeño script en la **consola de DevTools**, que extrae todos los `value` del `<select>` de destino y el UUID propio de Pedro.

- **Plata y bronce** (recepción sin límite): ataque **Sniper** sobre `id_jugador_origen`, enviando a Pedro desde cada aldea. Usando un `txt_cantidad` muy alto, el servidor transfiere el saldo completo, es decir **vacía por completo la cuenta de cada aldea** en un solo envío.
- **Oro** (solo se recibe una vez por día): como Pedro no puede recibir de todas las aldeas, se usó un ataque **Pitchfork** armando una **cadena de reenvíos** —cada aldea manda su oro a la siguiente y la última a Pedro—, consolidando todo el oro en una única transferencia final.

### Resultado

Pedro superó los tres objetivos holgadamente: **130.334 de oro, 84.834 de plata y 360.183 de bronce**, y todas las aldeas vecinas quedaron en 0.

![Desafío superado con el código; en la consola, las listas de UUIDs generadas con el script](images/aldeas-v2-03-resultado.webp)

**Código obtenido:** `136868cdc797f8c6698d5d1b1761aaf7`

### Causa raíz y mitigación
Idéntica a V1: usar UUIDs en lugar de ids numéricos **no arregla nada** mientras el servidor siga confiando en el origen que manda el cliente. El fix es el mismo (derivar el origen de la sesión, validar saldo y propiedad del recurso) y además **aplicar en servidor** el límite de "recibir oro 1 vez por día" —no alcanzó para frenar el ataque porque la consolidación por cadena lo esquiva reenviando entre aldeas.

---

## 3. Ventas ✅ Resuelto

### Objetivo
Fernando quiere saber **cuántas ventas hizo su competencia**. El código del desafío es el **MD5 de ese número**. Las ventas están en la ruta `/ventas`.

### Reconocimiento
- La raíz del sitio arranca con **404 Not Found** (es así a propósito, no está roto).
- `/ventas` redirige a `/ventas/`, que responde **400 "Bad request"** si no recibe lo que espera.
- Es una app **Django** (lo delatan sus páginas de error 403/404).
- Probando nombres de parámetro, el endpoint **solo acepta `id`** (cualquier otro → 400). Según el valor de `id` hay **tres respuestas distintas**:
  - `404 Not found` → **no existe** venta con ese id.
  - `403 Forbidden` → la venta **existe**, pero no muestra el detalle.
  - No aparece ningún `200`: como usuario anónimo, ninguna venta es "propia", así que todas las ajenas dan 403.

### La vulnerabilidad
Es un **Broken Access Control / IDOR con oráculo por código de estado** (OWASP A01). El control de acceso oculta el *contenido* de cada venta (403), pero el servidor **filtra la existencia** de cada registro respondiendo con un código distinto (403 = existe / 404 = no existe). No hace falta leer las ventas: alcanza con **contar los `id` que existen** (los que devuelven 403), enumerando el parámetro `id`.

### Cómo se contó
Primero se probó con el **Intruder de Burp Suite** (ataque Sniper sobre `id`), pero en la Community Edition el ataque es **muy lento** por el throttling.

![Ataque con el Intruder de Burp Suite enumerando el parámetro id](images/ventas-01-burp-intruder.png)

Por eso se usó un pequeño script en la **consola de DevTools**, que hace lo mismo (enumerar `id` y contar los 403) pero mucho más rápido gracias a las peticiones en paralelo:

```javascript
let n = 0, i = 0, ventas = 3000;
while (i <= ventas) {
  const b = [];
  for (let c = 0; c < 40 && i <= ventas; c++, i++) b.push(fetch("/ventas/?id=" + i).then(r => r.status));
  (await Promise.all(b)).forEach(s => { if (s === 403) n++; });
}
console.log("Ventas de la competencia:", n);
```

Se fue ampliando el rango de `id` hasta que el total **se estabilizó**:

| Rango de ids | Ventas existentes (403) |
|---|---|
| 0 – 1000 | 674 |
| 0 – 2000 | 1249 |
| 0 – 3000 | **1641** |
| 0 – 4000 | 1641 |

A partir de 3000 el número **ya no cambia** (sigue en 1641), lo que confirma que no hay ventas registradas más allá de ese punto: **la competencia hizo 1641 ventas**.

![Script en la consola enumerando y contando las ventas existentes](images/ventas-02-script.png)

![Resultado del script: 1641 ventas de la competencia](images/ventas-03-resultado.png)

### Resultado
El número de ventas de la competencia es **1641**. El código del desafío es el **MD5 de `1641`**.

![Generación del MD5 de 1641](images/ventas-04-md5.png)

**Código obtenido:** `10c272d06794d3e5785d5e7c5356e9ff`

### Causa raíz y mitigación
| | |
|---|---|
| **Causa** | El servidor responde con códigos distintos según el registro exista (403) o no (404). Esa diferencia convierte al endpoint en un oráculo que permite **enumerar y contar** registros ajenos sin verlos (information disclosure). |
| **Fix** | Responder **404 para todo** lo que el usuario no tiene permitido ver (no distinguir entre "ajeno" e "inexistente"), autorizar por propietario a partir de la sesión, y aplicar **rate limiting** para frenar la enumeración masiva. |

---

## Resumen

| Laboratorio | Vulnerabilidad | Técnica | Estado |
|---|---|---|---|
| Aldeas Inseguras | IDOR en `id_jugador_origen` | DevTools + Burp Repeater | ✅ `4ddbc953186051c75` |
| Aldeas Inseguras V2 | IDOR (UUID) + parámetro de recurso | Burp Intruder (Sniper + Pitchfork) | ✅ `136868cdc797f8c6698d5d1b1761aaf7` |
| Ventas | Broken Access Control / IDOR — oráculo por código de estado (403 vs 404) | Enumeración de `id` (Burp Intruder / script en consola) + MD5 | ✅ `10c272d06794d3e5785d5e7c5356e9ff` |

**Aprendizaje transversal:** nunca confiar en identificadores ni datos sensibles (origen, precio, cantidad, rol) que viajan desde el cliente. La autorización se resuelve siempre en el servidor, a partir de la identidad de la sesión y validando la propiedad del recurso.
