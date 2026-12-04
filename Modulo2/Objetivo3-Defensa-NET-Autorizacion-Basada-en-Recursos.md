# Módulo 2 · Objetivo 3 — Defensa .NET #2: Autorización basada en recursos

La idea es sacar la lógica de "quién puede qué" de los `if` repartidos por los controladores y centralizarla en un `AuthorizationHandler`. Así la regla se escribe una sola vez y el controlador solo pregunta "¿puede hacer esto?".

## 1. Handler con las reglas

```csharp
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;

public class DocumentAuthorizationHandler
    : AuthorizationHandler<OperationAuthorizationRequirement, Document>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        OperationAuthorizationRequirement requirement,
        Document resource)
    {
        var userId = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (userId is null) return Task.CompletedTask; // sin id, denegado

        var isOwner = resource.OwnerId == userId;

        switch (requirement.Name)
        {
            // Leer: dueño, usuario compartido, o Auditor
            case nameof(DocumentOperations.Read):
                if (isOwner
                    || resource.SharedWithUserIds.Contains(userId)
                    || context.User.IsInRole("Auditor"))
                    context.Succeed(requirement);
                break;

            // Editar y Eliminar: solo el dueño (el Auditor NO entra acá)
            case nameof(DocumentOperations.Update):
            case nameof(DocumentOperations.Delete):
                if (isOwner)
                    context.Succeed(requirement);
                break;
        }

        return Task.CompletedTask;
    }
}
```

La clave: solo llamo a `context.Succeed(requirement)` cuando la regla aplica. Si no, no hago nada y queda denegado. El Auditor cae solo en el `case Read`, por eso puede leer todo pero nunca editar ni borrar.

## 2. Controlador usando `IAuthorizationService`

```csharp
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[Authorize]
[ApiController]
[Route("api/[controller]")]
public class DocumentsController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly IAuthorizationService _authz;

    public DocumentsController(AppDbContext db, IAuthorizationService authz)
    {
        _db = db;
        _authz = authz;
    }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Get(int id)
    {
        var doc = await _db.Documents.FindAsync(id);
        if (doc is null) return NotFound();

        var result = await _authz.AuthorizeAsync(User, doc, DocumentOperations.Read);
        if (!result.Succeeded) return NotFound();

        return Ok(new { doc.Id, doc.Title, doc.Content });
    }

    [HttpPut("{id:int}")]
    public async Task<IActionResult> Update(int id, [FromBody] UpdateDocumentDto dto)
    {
        var doc = await _db.Documents.FindAsync(id);
        if (doc is null) return NotFound();

        var result = await _authz.AuthorizeAsync(User, doc, DocumentOperations.Update);
        if (!result.Succeeded) return NotFound();

        doc.Title = dto.Title;
        doc.Content = dto.Content;
        await _db.SaveChangesAsync();
        return NoContent();
    }

    [HttpDelete("{id:int}")]
    public async Task<IActionResult> Delete(int id)
    {
        var doc = await _db.Documents.FindAsync(id);
        if (doc is null) return NotFound();

        var result = await _authz.AuthorizeAsync(User, doc, DocumentOperations.Delete);
        if (!result.Succeeded) return NotFound();

        _db.Documents.Remove(doc);
        await _db.SaveChangesAsync();
        return NoContent();
    }
}

public record UpdateDocumentDto(string Title, string Content);
```

En los tres endpoints: traigo el documento, le paso el recurso al `IAuthorizationService` con la operación (Read/Update/Delete) y recién actúo si `Succeeded`. Toda la decisión vive en el handler, no en el controlador.

**Nota:** devuelvo `NotFound()` cuando la autorización falla por lo mismo del objetivo anterior (no confirmar que el documento existe → evitar enumeración), en vez de `Forbid()`.
