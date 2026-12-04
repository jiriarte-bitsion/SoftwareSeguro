# Módulo 2 · Objetivo 2 — Defensa .NET #1: Filtrar por propietario

## 1. Las tres vulnerabilidades IDOR

Todos los endpoints piden `[Authorize]`, así que el atacante es un usuario logueado legítimo que juega con los ids.

- **(A) `List` — `userId` por query string.** El listado confía en el `userId` que manda el cliente, no en el del token. Poniendo el id de otro, veo sus órdenes.
  `GET /api/orders?userId=<id-de-otro-usuario>`
- **(B) `Get` — detalle sin chequear propietario.** Hace `FindAsync(id)` y devuelve la orden sin validar de quién es. Cambio el id y leo la orden de cualquiera (total y dirección de envío incluidos).
  `GET /api/orders/1043`
- **(C) `Cancel` — borrado sin chequear propietario.** Igual que (B) pero peor: borra la orden sin validar dueño. Cancelo órdenes ajenas.
  `DELETE /api/orders/1043`

## 2. Controlador corregido

```csharp
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[Authorize]
[ApiController]
[Route("api/[controller]")]
public class OrdersController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly ILogger<OrdersController> _logger;

    public OrdersController(AppDbContext db, ILogger<OrdersController> logger)
    {
        _db = db;
        _logger = logger;
    }

    // El id del usuario SIEMPRE sale del token, nunca de la petición.
    private string UserId => User.FindFirstValue(ClaimTypes.NameIdentifier)!;

    // (A) GET /api/orders  -> ya no recibe userId
    [HttpGet]
    public async Task<IEnumerable<OrderDto>> List()
    {
        return await _db.Orders
            .Where(o => o.UserId == UserId)
            .Select(o => new OrderDto(o.Id, o.Total, o.ShippingAddress))
            .ToListAsync();
    }

    // (B) GET /api/orders/1043
    [HttpGet("{id:int}")]
    public async Task<ActionResult<OrderDto>> Get(int id)
    {
        // La condición de propiedad va DENTRO de la consulta.
        var order = await _db.Orders
            .Where(o => o.Id == id && o.UserId == UserId)
            .Select(o => new OrderDto(o.Id, o.Total, o.ShippingAddress))
            .FirstOrDefaultAsync();

        if (order is null)
        {
            await LogIfForeignAsync(id);
            return NotFound();
        }
        return order;
    }

    // (C) DELETE /api/orders/1043
    [HttpDelete("{id:int}")]
    public async Task<IActionResult> Cancel(int id)
    {
        var order = await _db.Orders
            .FirstOrDefaultAsync(o => o.Id == id && o.UserId == UserId);

        if (order is null)
        {
            await LogIfForeignAsync(id);
            return NotFound();
        }

        _db.Orders.Remove(order);
        await _db.SaveChangesAsync();
        return NoContent();
    }

    // Bonus: loguea solo cuando la orden existe pero es de otro (ataque real),
    // sin registrar datos sensibles (total, dirección, etc.).
    private async Task LogIfForeignAsync(int id)
    {
        if (await _db.Orders.AnyAsync(o => o.Id == id))
            _logger.LogWarning("Posible IDOR: usuario {UserId} intentó acceder a la orden ajena {OrderId}", UserId, id);
    }
}

public record OrderDto(int Id, decimal Total, string ShippingAddress);
```

## 3. ¿403 Forbidden o 404 Not Found?

**Conviene 404.** Si devuelvo 403 le estoy confirmando al atacante que esa orden **existe** (solo que no es suya), y con eso puede enumerar ids para mapear qué recursos hay, aunque no vea el contenido. Es exactamente el oráculo por código de estado que exploté en el lab de Ventas. Devolviendo **404 tanto para "no existe" como para "es de otro"**, las dos respuestas se ven iguales y no filtro nada.

## 4. Bonus — log de seguridad

Está en el código (`LogIfForeignAsync`): cuando la orden existe pero es de otro usuario, registro un `LogWarning` con el **id del usuario** (el del token) y el **id de la orden**. Nada de datos sensibles (ni total, ni dirección, ni la orden). Así queda el evento para auditoría/alertas, pero la respuesta al cliente sigue siendo un 404 neutro.
