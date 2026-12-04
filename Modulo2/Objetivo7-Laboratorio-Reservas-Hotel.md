# Módulo 2 · Objetivo 7 — Laboratorio "Reservas de Hotel"

## Objetivo
Estoy autenticada como **lucia**. Hay que anular **solo** las reservas de **esteban**, sin tocar las de lucia ni las de terceros. Si se cancela una reserva de otro usuario, el intento se invalida.

## Pasos

**1. Interceptar una acción propia para ver cómo viaja el id.**
Interceptando con Burp una petición de **cancelación/reprogramación** de una reserva mía (lucia), se ve que el id de la reserva no es un número suelto sino un string **codificado en Base64**. Con el Inspector de Burp, el `encoded_id` decodifica a un **id numérico** (ej. `MjA0NTE2` → `204516`). O sea, el endpoint identifica la reserva por `base64(<id_numerico>)`.

![Repeater: acción sobre la reserva, el id es Base64 que decodifica a un número](images/reservas-01-repeater-base64.png)

**2. Definir el rango de búsqueda.**
En el HTML de "mis reservas" están los ids (en Base64) de **lucia**. Decodificándolos quedan números consecutivos alrededor de **204512–205300**. Con eso armo un rango tentativo (~204000–206000) para barrer ids vecinos, que es donde deberían caer las de esteban.

**3. Fuerza bruta de ids consecutivos (IDOR) para ubicar las de esteban.**
El endpoint `GET /reserva/<encoded_id>/` devuelve el dueño de la reserva y **no valida la sesión** (el `?user=` se ignora): es un IDOR directo. Con un ataque **Sniper** del Intruder sobre el `encoded_id`, probando los números del rango codificados en Base64, se recorren los ids consecutivos y se filtra por la respuesta `"username": "esteban"`. Cada reserva responde además su `estado` (`pendiente` / `confirmada` / `cancelada`).

Así quedan identificadas todas las reservas de esteban (con su id y estado); se descartan las que ya figuran como `cancelada`.

![Enumeración: listado de las reservas de esteban con id, estado y fechas](images/reservas-02-script-esteban.png)

**4. Cancelar solo las reservas de esteban.**
Con la lista de ids de esteban, se arma un nuevo ataque **Sniper** del Intruder, esta vez sobre la **acción de cancelación** (`PATCH /reserva/<encoded_id>/?accion=cancelar`), usando como payloads **únicamente** los `encoded_id` de esteban. La respuesta confirma la baja: `{"ok": true, "estado": "cancelada", "username": "esteban"}`. Al limitar los payloads a los ids de esteban, no se toca ninguna reserva de lucia ni de terceros.

![Intruder: cancelación de las reservas de esteban, respuesta estado=cancelada](images/reservas-03-intruder-cancel.png)

## Resultado
Las reservas de **esteban** quedaron **canceladas**, mientras que las de lucia y las del resto de los usuarios conservan su estado. Criterio de éxito cumplido.

## Causa raíz y mitigación
| | |
|---|---|
| **Causa** | **IDOR** clásico: la reserva se referencia por un id que controla el cliente (`encoded_id`), y el server no valida que la reserva pertenezca al usuario de la sesión. El Base64 es solo **ofuscación** (no cifra ni autoriza), y el id numérico es **secuencial**, así que se enumeran y accionan reservas ajenas. Encima el `DEBUG=True` de Django filtró las rutas. |
| **Fix** | Validar en el server que la reserva sea del usuario autenticado en **cada** acción (leer, cancelar, reprogramar); no confiar en el id del cliente ni en parámetros tipo `?user=`. Usar ids no predecibles (UUID) **además** del control de propiedad, y apagar `DEBUG` en producción. |
