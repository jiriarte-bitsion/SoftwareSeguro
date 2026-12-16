# Módulo 4 · Objetivo 1 — Revisión de código .NET #1: Precios y cantidades que manda el cliente

## Consigna
Revisar un endpoint de checkout en ASP.NET Core. El frontend React arma el carrito y envía a la API cada producto con su cantidad y su **precio unitario**. Identificar qué datos no deberían confiarse, mostrar explotación, explicar por qué `min={1}` no protege a la API y reescribir el endpoint corregido.

## Código bajo análisis (con números de línea)
```csharp
 1  public record CartItem(int ProductId, int Quantity, decimal UnitPrice);
 2
 3  [Authorize]
 4  [ApiController]
 5  [Route("api/checkout")]
 6  public class CheckoutController : ControllerBase
 7  {
 8      private readonly AppDbContext _db;
 9      private readonly IPaymentGateway _payments;
10
11      public CheckoutController(AppDbContext db, IPaymentGateway payments)
12      {
13          _db = db;
14          _payments = payments;
15      }
16
17      [HttpPost]
18      public async Task<IActionResult> Checkout(List<CartItem> items)
19      {
20          var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)!;
21
22          decimal total = 0;
23          foreach (var item in items)
24              total += item.Quantity * item.UnitPrice;
25
26          _db.Orders.Add(new Order { UserId = userId, Total = total });
27          await _db.SaveChangesAsync();
28          await _payments.ChargeAsync(userId, total);
29
30          return Ok(new { total });
31      }
32  }
```

---

## 1. Datos que la API toma del cliente y no debería confiar

| Dato | Dónde | Problema |
|---|---|---|
| **`UnitPrice`** | **Línea 1** (campo del DTO) y **línea 24** (se usa en el cálculo) | El **precio lo pone el cliente**. El servidor nunca mira la base de datos: confía en el precio que viene en el JSON. Esta es la falla central. |
| **`Quantity`** | **Línea 1** y **línea 24** | La cantidad llega **sin validar**: puede ser `0`, negativa o enorme. No hay rango 1..99. |
| **La lista `items` entera** | **Línea 18** / **23** | Se itera **sin validar** que no esté vacía, que los `ProductId` existan ni que no haya duplicados. Lista vacía → `total = 0`. |
| **`total` resultante** | **Líneas 22–24, 28** | El total se calcula **100% con datos del cliente** y se cobra (línea 28) **sin verificar que sea positivo**. Un total `0` o negativo pasa igual. |

> El único dato confiable es `userId` (línea 20), que sale del token JWT (`User`), no del body.

---

## 2. Explotación — body de ejemplo y qué consigue el atacante

Todos estos requests se mandan directo a `POST /api/checkout` (con un JWT válido), **sin pasar por React**, usando Burp/curl.

### a) Precio a voluntad (price tampering) — la grave
```json
[ { "productId": 7, "quantity": 2, "unitPrice": 0.01 } ]
```
**Consigue:** llevarse 2 unidades de un producto real (que vale, p. ej., 100.000) **pagando 0,02**. El cobro (línea 28) se hace sobre el total falso. Variante `"unitPrice": 0` → **gratis**.

### b) Total negativo → crédito/reembolso
```json
[ { "productId": 7, "quantity": 1, "unitPrice": -100000 } ]
```
**Consigue:** `total = -100000`. Se llama a `ChargeAsync(userId, -100000)` (línea 28). Según el gateway, eso puede traducirse en un **reembolso/abono a favor del atacante**: le "pagan" por comprar. Lo mismo con `"quantity": -5`.

### c) Mezcla legítimo + manipulado
```json
[
  { "productId": 7,  "quantity": 1, "unitPrice": 100000 },
  { "productId": 99, "quantity": 1, "unitPrice": -99999 }
]
```
**Consigue:** combinar ítems para dejar el total en centavos, o meter un `productId` inexistente (nunca se valida que exista) para descontar.

### d) Carrito vacío
```json
[]
```
**Consigue:** se crea una `Order` con `Total = 0` y se cobra 0 (líneas 26–28). Ruido/estado inconsistente, órdenes basura.

**Resumen del impacto:** el atacante **fija el precio que paga** (desde gratis hasta negativo), es decir fraude económico directo contra el comercio. Es un caso de **Broken Access Control / confianza indebida en datos del cliente** (OWASP A01 y A04 *Insecure Design*; CWE-602 *Client-Side Enforcement of Server-Side Security*, CWE-20 *Improper Input Validation*).

---

## 3. ¿Por qué `min={1}` en React no protege a la API?

Porque `min={1}` es **validación de interfaz en el navegador**, no un control del servidor. La API es un **límite de confianza distinto**: cualquiera puede mandarle el HTTP POST directamente (Burp, curl, Postman) sin ejecutar nunca el React, por lo que el atributo del `<input>` jamás se evalúa. **Toda validación tiene que repetirse en el servidor**; lo del cliente es solo comodidad de UX.

---

## 4. Endpoint corregido

Principios aplicados: el cliente envía **solo `ProductId` y `Quantity`**; el **precio se busca en la base**; cantidad **1..99**; el **producto debe existir**; y si el total es **≤ 0 se rechaza**.

```csharp
// El cliente ya NO manda el precio.
public record CartItemDto(int ProductId, int Quantity);

[Authorize]
[ApiController]
[Route("api/checkout")]
public class CheckoutController : ControllerBase
{
    private const int MaxQtyPorProducto = 99;

    private readonly AppDbContext _db;
    private readonly IPaymentGateway _payments;

    public CheckoutController(AppDbContext db, IPaymentGateway payments)
    {
        _db = db;
        _payments = payments;
    }

    [HttpPost]
    public async Task<IActionResult> Checkout(List<CartItemDto> items)
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)!;

        // (1) El carrito no puede estar vacío.
        if (items is null || items.Count == 0)
            return BadRequest("El carrito está vacío.");

        // (2) Validar cantidades y consolidar líneas repetidas del mismo producto.
        var cantidades = new Dictionary<int, int>();
        foreach (var item in items)
        {
            if (item.Quantity < 1 || item.Quantity > MaxQtyPorProducto)
                return BadRequest($"Cantidad inválida para el producto {item.ProductId} (permitido: 1 a {MaxQtyPorProducto}).");

            cantidades[item.ProductId] = cantidades.GetValueOrDefault(item.ProductId) + item.Quantity;
            if (cantidades[item.ProductId] > MaxQtyPorProducto)
                return BadRequest($"Cantidad total inválida para el producto {item.ProductId}.");
        }

        // (3) Traer los precios REALES desde la base. Todos los productos deben existir.
        var ids = cantidades.Keys.ToList();
        var productos = await _db.Products
            .Where(p => ids.Contains(p.Id))
            .ToDictionaryAsync(p => p.Id);

        if (productos.Count != ids.Count)
            return BadRequest("El carrito contiene productos inexistentes.");

        // (4) Calcular el total con el precio del SERVIDOR, nunca con el del cliente.
        decimal total = 0m;
        foreach (var (productId, cantidad) in cantidades)
            total += productos[productId].Price * cantidad;

        // (5) Rechazar totales no positivos.
        if (total <= 0m)
            return BadRequest("El total de la compra es inválido.");

        var order = new Order { UserId = userId, Total = total };
        _db.Orders.Add(order);
        await _db.SaveChangesAsync();
        await _payments.ChargeAsync(userId, total);

        return Ok(new { total });
    }
}
```

### Qué cambió y por qué
- **El DTO ya no tiene `UnitPrice`.** El precio deja de ser un dato del cliente; se lee de `Products` (paso 4). Esto elimina el price tampering.
- **Cantidad acotada a 1..99** y consolidada por producto, así no se evade el tope mandando varias líneas del mismo `ProductId`.
- **Existencia obligatoria:** si algún `ProductId` no está en la base, se rechaza todo.
- **Total > 0** antes de cobrar: corta los casos de total cero o negativo.
- **El total se calcula en el servidor** con `decimal` (precisión monetaria), que es la única fuente de verdad.

### Endurecimiento opcional (recomendado, fuera del alcance mínimo)
- Validar **stock** disponible y descontarlo dentro de una **transacción** junto con la creación de la orden y el cobro.
- **Idempotencia** (un `Idempotency-Key` por checkout) para evitar cobros duplicados por reintentos.
- Usar **DataAnnotations** / FluentValidation (`[Range(1,99)]`) como primera barrera declarativa, además de la lógica anterior.
- Registrar/auditar intentos con cantidades o totales fuera de rango (señal de abuso).
