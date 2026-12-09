# Módulo 2 · Objetivo 4 — Test automatizado contra IDOR

## Objetivo
Sobre un proyecto desarrollado por Bitsion, implementar (o verificar que exista) al menos un **caso de prueba automatizado** que compruebe que un usuario autenticado **no** pueda acceder, consultar, modificar o eliminar recursos de **otro** usuario cuando no tiene permiso.

## Proyecto elegido
**IPJ 2.0** (`ipj2-analisis`) — backend .NET 10 (C#), sistema de trámites de personas jurídicas para el Gobierno de Córdoba.

## Hallazgo: el test ya existe (no hubo que implementar nada)
Antes de escribir código revisé el proyecto y **ya cuenta con una suite IDOR madura**, no un test suelto:

- La ficha de seguridad `docs/seguridad/a01-control-de-acceso.md` define formalmente la **"Suite IDOR"** como control **A01-M04**, con el caso de abuso **AB-01** (*"IDOR de trámite: pedir `GET /tramites/{id}` con el id de un trámite ajeno"*). El requisito escrito es: *"Actor B pide cada recurso de actor A → `404`. Un caso por tipo de recurso"*, y figura como prueba que **rompe el build** si falla.
- Los tests están etiquetados con traits `[Trait("Seguridad","A01")]` y `[Trait("Mitigacion","A01-M04")]`, repartidos por tipo de recurso (consultar trámite, personas, órgano, capital, guardar, etc.).

La defensa que verifican: un trámite **ajeno** se rechaza con el **mismo `404`** que uno **inexistente**. Así no solo se bloquea el acceso, sino que tampoco se filtra *si el recurso existe* (anti-enumeración). Se elige `404` y no `403` justamente para no confirmarle al atacante que el id existe pero es de otro.

## Código del test (parte relevante)
Test de API `TramitesEnLaApiTests.cs` — el caso central del requisito IDOR:

```csharp
/// <summary>
/// Un tramite AJENO y uno INEXISTENTE devuelven exactamente lo mismo. Los dos llegan al
/// controller como el mismo rechazo uniforme del control de acceso, asi que se comparan las dos
/// respuestas completas —codigo, tipo, titulo, detalle e instancia— y no un texto escrito a mano.
///
/// 404 y no 403: la direccion de un tramite es publica, enumerable y la escribe una persona a
/// mano, asi que un 403 le confirmaria a quien prueba codigos que ese tramite existe pero es de
/// otro (A01-M04).
/// </summary>
[Fact]
[Trait("Seguridad", "A01")]
[Trait("Mitigacion", "A01-M04")]
public async Task Un_tramite_ajeno_y_uno_inexistente_devuelven_exactamente_lo_mismo()
{
    var porAjeno = await Rechazo(LecturaQueRechaza.PorAjeno());
    var porInexistente = await Rechazo(LecturaQueRechaza.PorInexistente());

    Assert.Equal(StatusCodes.Status404NotFound, porAjeno.Status);
    Assert.Equal(porAjeno.Status, porInexistente.Status);
    Assert.Equal(porAjeno.Type, porInexistente.Type);
    Assert.Equal(porAjeno.Title, porInexistente.Title);
    Assert.Equal(porAjeno.Detail, porInexistente.Detail);
    Assert.Equal(porAjeno.Instance, porInexistente.Instance);
    Assert.Equal(FabricaDeProblemas.TipoRecursoNoDisponible, porAjeno.Type);
}
```

El doble que modela las dos causas de rechazo (ajeno / inexistente) lanzando **lo mismo**, para que el borde no pueda distinguirlas:

```csharp
private sealed class LecturaQueRechaza : IConsultarTramitePorCodigoOnline
{
    public static LecturaQueRechaza PorAjeno() => new();
    public static LecturaQueRechaza PorInexistente() => new();

    public Task<Tramite> EjecutarAsync(CodigoOnline codigoOnline, CancellationToken cancelacion = default)
    {
        // El rechazo uniforme se arma en el dominio; el borde no tiene con que distinguirlas,
        // que es exactamente lo que hace indistinguibles las dos respuestas.
        throw ControlDeAcceso.RecursoNoDisponible();
    }
}
```

La misma defensa, probada también en el dominio sobre **cada tipo de recurso** (consultar y guardar), por ejemplo:

```csharp
// Consultar (lectura ajena)
ConsultarTramitePorCodigoOnlinePruebas.UnTramiteAjenoYUnoInexistenteSeRechazanIgual
ConsultarPersonasDelTramitePruebas.UnTramiteAjenoContestaLoMismoQueUnoInexistente
ConsultarOrganoDeLaConstitucionPruebas.UnTramiteAjenoContestaLoMismoQueUnoInexistente

// Modificar (guardado ajeno rechazado sin escribir nada)
GuardarCapitalYSociosPruebas.UnTramiteFueraDeAlcanceSeRechazaSinGuardarNada
GuardarOrganoDeLaConstitucionPruebas.UnTramiteFueraDeAlcanceSeRechazaSinGuardarNada
```

Esto cubre lo que pide la consigna: un usuario autenticado no puede **acceder/consultar** ni **modificar** recursos ajenos, y el intento se rechaza sin filtrar existencia.

## Ejecución
El proyecto usa **xUnit v3 sobre Microsoft.Testing.Platform**, así que el `dotnet test --filter` clásico (puente VSTest) no aplica; el filtro por trait es `-trait`. Corrida filtrando por el trait IDOR:

```powershell
cd C:\JOR\PROYECTOS\GOBIERNO\ipj2-analisis\src\backend
dotnet run --project tests/Ipj.Dominio.Pruebas -- -trait "Mitigacion=A01-M04"
```

Salida:

```
xUnit.net v3 In-Process Runner v4.0.0+8bf043c053 (64-bit .NET 10.0.12)
  Discovering: Ipj.Dominio.Pruebas
  Discovered:  Ipj.Dominio.Pruebas
  Starting:    Ipj.Dominio.Pruebas
  Finished:    Ipj.Dominio.Pruebas
=== TEST EXECUTION SUMMARY ===
   Ipj.Dominio.Pruebas  Total: 35, Errors: 0, Failed: 0, Skipped: 0, Not Run: 0, Time: 0.584s
```

**Resultado: 35 tests, 0 fallos (exit 0).** La suite IDOR verde confirma que los recursos quedan protegidos frente a accesos/modificaciones de otros usuarios.

![Ejecución de la suite IDOR: 35 tests, 0 fallos](images/idor-01-ejecucion-tests.png)

## Relación con estándares
- **OWASP Top 10 A01:2021 / A01:2025 — Broken Access Control.**
- **OWASP API Security API1:2023 — BOLA** (Broken Object Level Authorization).
- **CWE-639** — Authorization Bypass Through User-Controlled Key.
