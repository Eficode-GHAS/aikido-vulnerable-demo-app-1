using Microsoft.AspNetCore.Mvc;

namespace SastBench.Controllers;

[ApiController]
[Route("docs")]
public class DocumentsController : ControllerBase
{
    private const string DocsDir = "/srv/app/documents";
    private static readonly HashSet<string> PublicDocuments = new() { "terms.txt", "privacy.txt", "imprint.txt" };

    [HttpGet("a")]
    public IActionResult Handler01([FromQuery] string name)
    {
        return PhysicalFile(Path.Combine(DocsDir, name), "application/octet-stream");
    }

    [HttpGet("b")]
    public IActionResult Handler02([FromQuery] string name)
    {
        var text = System.IO.File.ReadAllText(DocsDir + "/" + name);
        return Content(text, "text/plain");
    }

    [HttpGet("c")]
    public IActionResult Handler03([FromQuery] string name)
    {
        var fileName = Path.GetFileName(name);
        return PhysicalFile(Path.Combine(DocsDir, fileName), "application/octet-stream");
    }

    [HttpGet("d")]
    public IActionResult Handler04([FromQuery] string name)
    {
        var fullPath = Path.GetFullPath(Path.Combine(DocsDir, name));
        if (!fullPath.StartsWith(DocsDir + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            return Forbid();
        }
        return PhysicalFile(fullPath, "application/octet-stream");
    }

    [HttpGet("e")]
    public IActionResult Handler05([FromQuery] string name)
    {
        if (!PublicDocuments.Contains(name))
        {
            return NotFound();
        }
        var text = System.IO.File.ReadAllText(Path.Combine(DocsDir, name));
        return Content(text, "text/plain");
    }

    [HttpGet("f")]
    public IActionResult Handler06([FromQuery] Guid id)
    {
        return PhysicalFile(Path.Combine(DocsDir, id + ".pdf"), "application/pdf");
    }
}
