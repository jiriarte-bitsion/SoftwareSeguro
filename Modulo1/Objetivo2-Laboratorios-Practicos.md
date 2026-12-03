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

## 2. Aldeas Inseguras V2 🔄 En progreso (misma técnica, a mayor escala)

### Objetivo
Pedro necesita **34.000 de oro, 38.000 de plata y 56.000 de bronce**.

### Diferencias respecto de V1
- Los ids de jugador ya no son numéricos simples sino **UUIDs** (ej. `a1b2c3d4-...`), más difíciles de adivinar pero igualmente **expuestos en el HTML** (`value` de los `<option>`).
- La petición **suma el tipo de recurso**: ahora el cuerpo lleva además un parámetro de recurso (oro/plata/bronce), algo como:

```
POST /src/ctl/enviar_mercancia.ctl.php
id_jugador_origen=<uuid-victima>&select_jugador_destino=<uuid-pedro>&txt_cantidad=<monto>&tipo_recurso=<oro|plata|bronce>
```

- **Reglas:** el oro solo puede **recibirse una vez por día** (por aldea), pero plata y bronce **no tienen límite**. Esto condiciona la estrategia:
  - **Plata y bronce:** un único envío grande por víctima alcanza; se pueden acumular montos enormes rápido.
  - **Oro:** como el destino (Pedro) solo recibe oro una vez al día, hay que **repartir el origen entre muchas aldeas** y/o jugar con el límite; se necesitan varias víctimas distintas para sumar 34.000.

La técnica es idéntica a V1 (IDOR en `id_jugador_origen`), solo que hay **muchos UUIDs** y **tres recursos**, por lo que conviene automatizar.

### ¿Se puede automatizar en Burp? → Sí, con **Intruder**

Sí, no hace falta hacerlo a mano uno por uno. Burp Intruder hace exactamente ese "for": toma una petición base y **sustituye una o más posiciones** por cada valor de una lista de payloads.

**Receta recomendada (dos variantes):**

**a) Drenar un recurso de todas las aldeas → tipo de ataque *Sniper*.**
1. Recolectá todos los UUIDs de los `<option>` del select (DevTools → copiá el HTML, o desde la consola:
   `[...document.querySelectorAll('#select_jugador_destino option')].map(o=>o.value)`).
2. Mandá la petición al Intruder (`Ctrl+I`).
3. Marcá **una sola posición de payload**: el valor de `id_jugador_origen`. Dejá fijos `select_jugador_destino` = UUID de Pedro, `txt_cantidad` = un número bien alto y `tipo_recurso` = `plata` (o `bronce`).
4. Payloads = **Simple list** con todos los UUIDs de las víctimas.
5. *Start attack*. Cada request envía el recurso de una víctima distinta a Pedro.
6. Repetí cambiando `tipo_recurso` a `bronce` y luego a `oro`.

**b) Variar aldea y recurso al mismo tiempo → *Cluster bomb* (todas las combinaciones) o *Pitchfork* (en paralelo).**
- Posición 1 = `id_jugador_origen` (lista de UUIDs).
- Posición 2 = `tipo_recurso` (lista `oro`, `plata`, `bronce`).
- *Cluster bomb* prueba cada aldea × cada recurso automáticamente.

**Limitaciones de la Community Edition (importante):**
- El Intruder de la versión Community está **"throttled"** (limitado a ~1 request/segundo y sin ataques turbo). Para listas de decenas de UUIDs funciona igual, solo que tarda un poco.
- Como alternativa gratis y más rápida se puede scriptear el mismo ataque con un `for` en **curl**/**Python `requests`** reutilizando la cookie de sesión:

```bash
# Ejemplo conceptual (laboratorio). Reemplazar COOKIE, PEDRO y la lista de víctimas.
for uuid in $(cat victimas.txt); do
  for rec in oro plata bronce; do
    curl -s "https://<host>/src/ctl/enviar_mercancia.ctl.php" \
      -H "Cookie: PHPSESSID=<COOKIE>" \
      --data-urlencode "id_jugador_origen=$uuid" \
      --data-urlencode "select_jugador_destino=<PEDRO>" \
      --data-urlencode "txt_cantidad=999999" \
      --data-urlencode "tipo_recurso=$rec"
  done
done
```

### Ejecución y progreso

Se recolectaron los **44 UUIDs** de las aldeas desde el `<select>` con la consola de DevTools y se cargaron como *Simple list* en el Intruder (ataque **Sniper** sobre `id_jugador_origen`). El UUID propio de Pedro (`bdbcc9b006186e87657912bbb0411a37`, visible en el campo oculto `id_jugador_origen`) no aparece en esa lista, así que no hubo que excluirlo.

Primera corrida con `tipo_recurso = plata` y `txt_cantidad` alto: las **44 peticiones devolvieron `200 OK`**.

![Resultados del ataque Intruder: 44 peticiones, todas 200 OK](images/aldeas-v2-01-intruder.png)

Resultado en la aldea de Pedro: la **plata quedó drenada de todas las aldeas vecinas** (columna *Plata* en 0) y Pedro pasó a **84.834 de plata**, superando los 38.000 pedidos. El oro (4.390) y el bronce (4.463) siguen casi en el valor inicial.

![Estado de la aldea de Pedro tras drenar la plata; la columna Plata de las aldeas vecinas quedó en 0](images/aldeas-v2-02-progreso.webp)

**Recursos conseguidos hasta ahora:**

| Recurso | Objetivo | Pedro | Estado |
|---|---|---|---|
| 🥇 Oro | 34.000 | 4.390 | ⏳ pendiente |
| 🥈 Plata | 38.000 | 84.834 | ✅ logrado |
| 🥉 Bronce | 56.000 | 4.463 | ⏳ pendiente |

Esto confirma que el servidor envía `min(cantidad_pedida, saldo_de_la_víctima)`: con un `txt_cantidad` enorme se vacía por completo cada aldea de una sola pasada.

**Siguientes pasos:** repetir el mismo ataque cambiando `tipo_recurso` a `bronce` (sin límite, igual que la plata: un envío grande por aldea alcanza) y luego a `oro`. Con el **oro** hay que considerar la regla de "recibir 1 vez por día": el total acumulado de todas las aldeas supera holgadamente los 34.000, pero si el límite bloquea las transferencias conviene verificar si entra de una o si obliga a repartir en varias corridas.

> **Pendiente:** completar oro y bronce y registrar el código de desafío de V2 → `____________`.

---

## 3. Ventas ⏳ Pendiente

> Reto aún no resuelto. Se completará con los pasos y el código una vez ejecutado.
>
> **Hipótesis de trabajo:** por el nombre y el patrón del módulo, es muy probable que sea otra variante de **Broken Access Control / IDOR** (o manipulación de parámetros de precio/cantidad, p. ej. alterar `precio`, `total` o `id_venta` en la petición de compra, o un *mass assignment*). La metodología será la misma:
> 1. Mapear el formulario/endpoint con DevTools.
> 2. Interceptar la petición con el Proxy de Burp.
> 3. Identificar el parámetro controlable que el servidor no valida.
> 4. Modificarlo con Repeater (o automatizar con Intruder) y verificar el impacto.

*(Sección a completar.)*

---

## Resumen

| Laboratorio | Vulnerabilidad | Técnica | Estado |
|---|---|---|---|
| Aldeas Inseguras | IDOR en `id_jugador_origen` | DevTools + Burp Repeater | ✅ `4ddbc953186051c75` |
| Aldeas Inseguras V2 | IDOR (UUID) + parámetro de recurso | Burp Intruder (Sniper/Cluster bomb) | 🔄 En progreso (plata ✅, oro/bronce pendientes) |
| Ventas | A confirmar (prob. IDOR / manipulación de parámetros) | Proxy + Repeater/Intruder | ⏳ Pendiente |

**Aprendizaje transversal:** nunca confiar en identificadores ni datos sensibles (origen, precio, cantidad, rol) que viajan desde el cliente. La autorización se resuelve siempre en el servidor, a partir de la identidad de la sesión y validando la propiedad del recurso.
