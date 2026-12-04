# Módulo 2 · Objetivo 9 — Riesgo de hallazgos IDOR y Ley 25.326

## 1. Ley 25.326 — Protección de Datos Personales

Es la ley argentina que regula el tratamiento de datos personales. Para lo que nos importa (seguridad), las obligaciones clave son:

- **Art. 9 — Seguridad de los datos:** el responsable de la base debe adoptar las **medidas técnicas y organizativas** necesarias para garantizar la seguridad y confidencialidad de los datos, y evitar su adulteración, pérdida, consulta o tratamiento **no autorizado**. Prohíbe expresamente guardar datos en bases que no reúnan condiciones técnicas de integridad y seguridad.
- **Art. 10 — Deber de confidencialidad:** quienes tratan los datos están obligados al **secreto profesional**, incluso después de terminada la relación con el titular.
- **Art. 4 — Calidad de los datos:** los datos solo se usan para la finalidad para la que se recolectaron.

En criollo: si guardás datos de personas, estás obligado por ley a protegerlos y a que solo los vea quien tiene que verlos. El control (y las sanciones) hoy están a cargo de la **AAIP** (Agencia de Acceso a la Información Pública).

## 2. ¿El proyecto tuvo IDOR?

Sí, y de sobra. En este mismo curso los antecedentes son directos:

- **Módulo 1 — Aldeas Inseguras (V1 y V2):** IDOR en `id_jugador_origen`, se enviaba oro/recursos en nombre de otras aldeas cambiando el id.
- **Módulo 1 — Ventas:** IDOR en `/ventas/?id=`, se enumeraban registros ajenos por el código de estado (403 vs 404).
- **Módulo 2 — ejercicios de defensa .NET:** controladores que traían la orden/documento por id **sin validar el propietario** (`FindAsync(id)` suelto). Es el patrón clásico de IDOR, ya corregido metiendo la condición de propiedad en la consulta y usando autorización basada en recursos.

O sea, no hace falta buscar mucho: el patrón a revisar en el código es siempre el mismo → **todo endpoint que recibe un id y trae el recurso sin chequear que sea del usuario de la sesión**.

## 3. ¿Un IDOR puede exponer datos protegidos por la ley? — Caso

Sí, totalmente. Caso concreto en la app multiempresa:

Un usuario de **Empresa A**, autenticado y legítimo, pide `GET /api/facturas/1043`, que en realidad es una factura de **Empresa B**. El endpoint no valida a qué empresa pertenece la factura, así que la devuelve. Esa factura trae **nombre, CUIT/DNI, domicilio y detalle del cliente** → eso son **datos personales**.

Con solo cambiar el id, se accede a datos de titulares sin autorización. Eso es una **fuga de datos personales** y viola directamente el **art. 9** (seguridad / acceso no autorizado) y el **art. 10** (confidencialidad) de la Ley 25.326. Además, en un contexto multiempresa, un IDOR deja que una empresa espíe los datos de la competencia.

**Conclusión:** un IDOR no es "solo" un bug de permisos; cuando el recurso expuesto tiene datos personales, pasa a ser un **incumplimiento legal**, y eso lo sube al tope de la lista de prioridades para corregir.
