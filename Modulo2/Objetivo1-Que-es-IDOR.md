# Módulo 2 · Objetivo 1 — ¿Qué es un IDOR?

## 1. Definición y por qué es de autorización

Un IDOR (Insecure Direct Object Reference) es cuando la app usa un identificador que manda el cliente (un id, un UUID, un nombre de archivo) para traer o tocar un recurso, pero **no chequea que ese recurso sea tuyo**. Entonces cambiás el id y accedés a datos de otro.

Es una falla de **autorización** y no de autenticación porque el usuario **ya está logueado y es quien dice ser**; el problema es que el server no valida si *tiene permiso* sobre ese objeto puntual. La autenticación responde "¿quién sos?", la autorización "¿podés hacer esto?". El IDOR falla en la segunda.

## 2. Relación con los estándares

- **OWASP Top 10 A01:2021 (Broken Access Control):** el IDOR es uno de los casos más típicos de control de acceso roto. A01 es la categoría general, el IDOR es una de sus variantes.
- **OWASP API Security API1:2023 (BOLA):** es el mismo IDOR pero en APIs. BOLA (Broken Object Level Authorization) es exactamente esto: el endpoint no valida que el objeto pedido pertenezca al usuario. Es el riesgo #1 en APIs.
- **CWE-639:** es la clasificación técnica de la debilidad, "Authorization Bypass Through User-Controlled Key". Describe la causa: autorizar en base a una clave que controla el usuario.

En resumen: A01 es la familia, BOLA es el mismo problema en APIs y CWE-639 es el nombre técnico de la debilidad.

## 3. Escalamiento horizontal vs vertical

- **Horizontal:** accedés a datos de **otro usuario de tu mismo nivel**. Ejemplo: estoy logueado y pido `GET /api/facturas/1043`, que es la factura de otro cliente. Mismo rol, pero datos que no son míos.
- **Vertical:** accedés a **funciones de un rol superior**. Ejemplo: un usuario común llama `DELETE /api/facturas/1043` o `GET /api/admin/facturas`, acciones que deberían ser solo de un admin.

La diferencia: horizontal es "de costado" (otro usuario igual), vertical es "para arriba" (más privilegios).

## 4. Dónde puede viajar el identificador vulnerable

Además de la URL (`/api/facturas/1043`):

1. **Query string:** `?id=1043`.
2. **Body (JSON o form):** `{"factura_id": 1043}`.
3. **Headers:** uno custom tipo `X-User-Id: 1043`.
4. **Cookies:** una cookie `user_id=1043` o similar.
5. **Nombre de archivo:** `/descargas/factura_1043.pdf`.

## 5. ¿Los GUIDs solucionan un IDOR?

No. **Ayudan, pero no lo arreglan.** Un GUID es difícil de adivinar, así que suma como capa extra, pero sigue siendo **seguridad por oscuridad**: si el server no valida la propiedad del recurso, basta con que el GUID se filtre (en una URL compartida, un log, un listado, la respuesta de otro endpoint) para explotarlo igual. Lo vimos en Aldeas Inseguras V2: los ids eran UUIDs y estaban expuestos en el HTML, el ataque fue idéntico. La solución real es **validar en el server que el objeto pertenezca al usuario de la sesión**, use id numérico o GUID.
