# Módulo 4 · Objetivo 2 — Revisión de código .NET #2: Condición de carrera al canjear un cupón

## Consigna
Un cupón de un solo uso suma saldo a la billetera. El endpoint primero **verifica** que el cupón no fue usado y después lo **marca** como usado, en dos pasos separados → **TOCTOU** (Time Of Check to Time Of Use). Hay que señalar el CHECK y el USE, armar la línea de tiempo con dos peticiones simultáneas, explicar por qué `lock` de C# no alcanza con múltiples instancias, y entregar el código corregido.

## Código bajo análisis (con números de línea)
```csharp
 1  [Authorize]
 2  [ApiController]
 3  [Route("api/coupons")]
 4  public class CouponsController : ControllerBase
 5  {
 6      private readonly AppDbContext _db;
 7      public CouponsController(AppDbContext db) => _db = db;
 8
 9      // POST /api/coupons/BIENVENIDA500/redeem
10      [HttpPost("{code}/redeem")]
11      public async Task<IActionResult> Redeem(string code)
12      {
13          var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)!;
14
15          var coupon = await _db.Coupons.SingleOrDefaultAsync(c => c.Code == code);
16          if (coupon is null || coupon.Used)
17              return BadRequest("Cupón inválido o ya usado");
18
19          var wallet = await _db.Wallets.SingleAsync(w => w.UserId == userId);
20          wallet.Balance += coupon.Amount;
21          coupon.Used = true;
22          await _db.SaveChangesAsync();
23
24          return Ok(new { wallet.Balance });
25      }
26  }
```

---

## 1. CHECK y USE

- **CHECK** → **línea 16**: `if (coupon is null || coupon.Used)` (apoyado en la lectura de la **línea 15**). Acá se verifica que el cupón no fue usado.
- **USE** → **línea 21**: `coupon.Used = true;`, que recién se **persiste** en la **línea 22** (`SaveChangesAsync`). Acá se marca como usado.

La **ventana de carrera** es todo lo que pasa entre la línea 16 y la línea 22: durante ese lapso el cupón sigue figurando como **no usado** en la base para cualquier otra petición.

---

## 2. Línea de tiempo con dos peticiones simultáneas (A y B)

Mismo usuario (o dos pidiendo el mismo código), mismo cupón `BIENVENIDA500` (Amount = 500), disparadas casi a la vez:

| Tiempo | Petición A | Petición B | Estado en la base |
|---|---|---|---|
| t1 | **(L15)** lee cupón → `Used = false` | | `Used = false` |
| t2 | | **(L15)** lee cupón → `Used = false` | `Used = false` |
| t3 | **(L16)** CHECK pasa (no usado) | | `Used = false` |
| t4 | | **(L16)** CHECK pasa (no usado) | `Used = false` |
| t5 | **(L20)** `Balance += 500` · **(L21)** `Used=true` · **(L22)** guarda | | `Used = true`, saldo +500 |
| t6 | | **(L20)** `Balance += 500` · **(L21)** `Used=true` · **(L22)** guarda | `Used = true`, saldo **+500 otra vez** |

**Resultado:** las dos peticiones leyeron el cupón **antes** de que alguna lo marcara como usado (t1–t4), así que **ambas pasan el CHECK**. Después cada una suma 500 a la billetera (t5 y t6). El usuario termina con **+1000 por un cupón de un solo uso**. El `Used = true` de B simplemente re-escribe un valor que ya estaba en `true`: no deshace el crédito doble.

> Con N peticiones concurrentes que entren todas antes del primer `SaveChanges`, el saldo se multiplica por N. Es un fallo de **diseño inseguro / TOCTOU** (OWASP A04 *Insecure Design*; CWE-367 *Time-of-check Time-of-use Race Condition*).

---

## 3. ¿Por qué `lock` de C# no alcanza con múltiples instancias?

`lock` de C# es un **mutex en memoria de un solo proceso**: funciona tomando un objeto de sincronización que vive en el **heap de esa instancia**. Solo serializa los hilos **dentro de ese mismo proceso** (una sola CLR / AppDomain).

En producción la API suele estar **escalada horizontalmente**: varias instancias (contenedores, pods, VMs) detrás de un balanceador de carga. **Cada instancia es un proceso distinto con su propio objeto de lock**, y ninguna ve el lock de la otra. Si la petición A cae en la instancia 1 y la B en la instancia 2, **las dos entran a la sección crítica a la vez** → la carrera persiste igual. (Además, `lock` no se puede usar con `await` adentro y no sobrevive a un reinicio del proceso.)

**Qué garantiza la exclusión mutua entre todas las instancias:** llevar el control a un **recurso compartido que todas las instancias ven**, es decir **la base de datos** o un **servicio de lock distribuido**:

- **Operación atómica en la base (lo más robusto):** un `UPDATE ... WHERE Used = false` condicional, o **concurrencia optimista** con `rowversion`/`[Timestamp]`, o **lock pesimista de fila** (`SELECT ... FOR UPDATE`), o una **restricción UNIQUE** sobre la tabla de canjes. La base es el único punto compartido y serializa el acceso a esa fila.
- **Lock distribuido:** Redis (Redlock), ZooKeeper o `sp_getapplock` de SQL Server, que sí es visible por todas las instancias.

La solución preferida es la **atómica en la base**, porque la exclusión la impone la única fuente de verdad que comparten todas las instancias, sin depender de la memoria de ningún proceso.

---

## 4. Código corregido

Idea central: fusionar el CHECK y el USE en **una sola operación atómica en la base**. En vez de "leer, decidir, escribir", se hace un `UPDATE` condicional que **solo marca el cupón como usado si todavía no lo estaba**; la base garantiza que, entre dos peticiones concurrentes sobre la misma fila, **solo una obtiene `filas_afectadas = 1`**. Únicamente esa acredita el saldo.

```csharp
[HttpPost("{code}/redeem")]
public async Task<IActionResult> Redeem(string code)
{
    var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)!;

    var coupon = await _db.Coupons.SingleOrDefaultAsync(c => c.Code == code);
    if (coupon is null)
        return BadRequest("Cupón inválido o ya usado");

    await using var tx = await _db.Database.BeginTransactionAsync();

    // CHECK + USE atómico: marca Used=true SOLO si estaba en false.
    // La base serializa; de dos peticiones concurrentes, una obtiene 1 y la otra 0.
    var gano = await _db.Coupons
        .Where(c => c.Id == coupon.Id && !c.Used)
        .ExecuteUpdateAsync(s => s.SetProperty(c => c.Used, true));

    if (gano == 0)
    {
        await tx.RollbackAsync();
        return BadRequest("Cupón inválido o ya usado");
    }

    // Solo la petición ganadora llega acá: acredita una única vez.
    var wallet = await _db.Wallets.SingleAsync(w => w.UserId == userId);
    wallet.Balance += coupon.Amount;
    await _db.SaveChangesAsync();

    await tx.CommitAsync();
    return Ok(new { wallet.Balance });
}
```

### Por qué esto cierra la carrera
- El `UPDATE ... WHERE !Used` **es el CHECK y el USE en un mismo paso atómico**: ya no hay ventana entre verificar y marcar.
- Dos peticiones simultáneas chocan sobre **la misma fila**; la base las serializa y la segunda ve `Used = true`, por lo que su `UPDATE` afecta **0 filas** y se rechaza. **El saldo se suma una sola vez**, incluso en **instancias distintas**, porque el control lo impone la base, no la memoria del proceso.
- La transacción agrupa el marcado del cupón y el crédito de la billetera: o se confirman juntos o no se confirma nada.

### Alternativas equivalentes (misma idea, distinta técnica)
- **Concurrencia optimista (EF Core):** agregar `[Timestamp] public byte[] RowVersion { get; set; }` a `Coupon`. Al hacer `coupon.Used = true; SaveChangesAsync()`, el perdedor recibe `DbUpdateConcurrencyException` y se rechaza su canje.
- **Lock pesimista:** `SELECT ... FOR UPDATE` sobre la fila del cupón al inicio de la transacción, para que la segunda petición espere.
- **Restricción UNIQUE:** una tabla `CouponRedemptions` con índice único por `CouponId` (o `CouponId+UserId` según la regla); el segundo `INSERT` viola el UNIQUE y falla. Deja además traza del canje.
- **Idempotencia:** aceptar una `Idempotency-Key` por canje para que un reintento del cliente no acredite de nuevo.
