using Microsoft.AspNetCore.Mvc;

namespace SastBench.Controllers;

[ApiController]
[Route("proxy")]
public class ProxyController : ControllerBase
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(5) };
    private static readonly HashSet<string> AllowedHosts = new() { "api.example.com", "status.example.com" };

    private static readonly Dictionary<string, string> ServiceUrls = new()
    {
        ["billing"] = "https://billing.internal.example.com/health",
        ["search"] = "https://search.internal.example.com/health",
    };

    [HttpGet("a")]
    public async Task<IActionResult> Handler01([FromQuery] string url)
    {
        return Content(await Http.GetStringAsync(url), "text/plain");
    }

    [HttpGet("b")]
    public async Task<IActionResult> Handler02([FromQuery] string host)
    {
        return Content(await Http.GetStringAsync($"http://{host}/status"), "text/plain");
    }

    [HttpGet("c")]
    public async Task<IActionResult> Handler03([FromQuery] string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)
            || uri.Scheme != Uri.UriSchemeHttps
            || !AllowedHosts.Contains(uri.Host))
        {
            return BadRequest();
        }
        return Content(await Http.GetStringAsync(uri), "text/plain");
    }

    [HttpGet("d")]
    public async Task<IActionResult> Handler04([FromQuery] int id)
    {
        return Content(await Http.GetStringAsync($"https://api.example.com/items/{id}"), "text/plain");
    }

    [HttpGet("e")]
    public async Task<IActionResult> Handler05([FromQuery] string q)
    {
        var url = "https://api.example.com/search?q=" + Uri.EscapeDataString(q);
        return Content(await Http.GetStringAsync(url), "text/plain");
    }

    [HttpGet("f")]
    public async Task<IActionResult> Handler06([FromQuery] string service)
    {
        if (!ServiceUrls.TryGetValue(service, out var url))
        {
            return NotFound();
        }
        return Content(await Http.GetStringAsync(url), "text/plain");
    }
}
