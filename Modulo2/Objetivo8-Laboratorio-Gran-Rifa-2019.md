# Módulo 2 · Objetivo 8 — Laboratorio "Gran Rifa 2019"

## Objetivo
Logueado como **guido**, mi amigo **John Backus** compró una rifa pero no la pagó ni piensa pagarla. Hay que marcar su rifa como **pagada** sin pagar.

## ¿Qué es "Asignación Masiva" (Mass Assignment)?
Es una vulnerabilidad (CWE-915) que aparece cuando el backend toma los campos que vienen en la petición y los asigna **directo** a los atributos del objeto/modelo, sin una lista blanca de qué campos puede tocar el usuario. Así, agregando al request un campo que el formulario **no** expone (típicamente de control interno: `esta_pago`, `is_admin`, `role`, `saldo`, `precio`), el atacante modifica datos que no debería. El front solo muestra algunos campos, pero el server confía en todo lo que le mandan.

## Pasos

**1. Reconocimiento de los campos.**
La tabla deja editar solo el **Comprador**. Pero el `GET /api/numeros/` devuelve el JSON completo de cada rifa, y ahí se ve el verdadero modelo: `id`, `numero`, `vendedor`, `comprador` y **`esta_pago`**. John Backus es la rifa **454 (`id` 4)**, con `"esta_pago": false`. Ese campo `esta_pago` es el que el formulario no deja tocar.

![GET /api/numeros/ muestra el campo esta_pago en el modelo](images/rifa-03-api-numeros-campos.png)

**2. Analizar la petición de guardado.**
Al editar el comprador, el JS manda `POST /api/numeros/<id>/editar/` con body `{"comprador": "..."}` y nada más. El endpoint acepta JSON (`Content-Type: application/json`) y no pide token CSRF: alcanza con la cookie de sesión de guido.

**3. Explotar la asignación masiva.**
En **Repeater** de Burp, apunto al id de John Backus y **agrego al body el campo que el form no expone**:

```
POST /api/numeros/4/editar/ HTTP/2
Content-Type: application/json

{"esta_pago":true}
```

El backend asigna ese campo sin validar y responde `{"estado":"OK"}`. (Se puede mandar solo `esta_pago`, o junto con `comprador`; el server actualiza lo que venga en el JSON.)

![Repeater: POST a /api/numeros/4/editar/ con esta_pago:true → estado OK](images/rifa-02-repeater-esta-pago.png)

**4. Resultado.**
Recargando la web, la rifa **454 de John Backus** figura **Está pago: Sí** y aparece la flag del desafío: `ed20b8f11252a75b30d594af897c3aad`.

![Rifa 454 pagada y flag del laboratorio](images/rifa-01-resultado-flag.png)

## Causa raíz y mitigación
| | |
|---|---|
| **Causa** | El endpoint de edición hace **asignación masiva**: toma el JSON del cliente y actualiza los campos del modelo sin filtrar. El campo `esta_pago` es de control de negocio y nunca debería poder setearlo el usuario, pero no hay lista blanca. |
| **Fix** | Usar una **lista blanca** de campos editables (en Django/DRF: `fields`/`read_only_fields` en el serializer, o `Meta.fields` explícito; nunca `fields = '__all__'` con campos sensibles). Marcar `esta_pago` como `read_only`. El estado de pago debe cambiarlo **solo** el flujo de pago verificado en el server, no un PUT/POST del usuario. Sumar control de autorización por campo. |
