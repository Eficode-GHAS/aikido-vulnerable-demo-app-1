using Microsoft.AspNetCore.Mvc;

namespace SastBench.Controllers;

[ApiController]
[Route("login")]
public class AuthRedirectController : ControllerBase
{
    private static readonly HashSet<string> TrustedRedirectHosts = new() { "example.com", "www.example.com" };

    private static readonly Dictionary<string, string> LandingPages = new()
    {
        ["home"] = "/",
        ["settings"] = "/settings",
        ["billing"] = "/billing",
    };

    [HttpGet("a")]
    public IActionResult Handler01([FromQuery] string next)
    {
        return Redirect(next);
    }

    [HttpGet("b")]
    public IActionResult Handler02([FromQuery] string domain)
    {
        return Redirect("https://" + domain + "/welcome");
    }

    [HttpGet("c")]
    public IActionResult Handler03([FromQuery] string next)
    {
        return LocalRedirect(next);
    }

    [HttpGet("d")]
    public IActionResult Handler04([FromQuery] string next)
    {
        return Url.IsLocalUrl(next) ? Redirect(next) : Redirect("/");
    }

    [HttpGet("e")]
    public IActionResult Handler05([FromQuery] string page)
    {
        return Redirect(LandingPages.TryGetValue(page, out var target) ? target : "/");
    }

    [HttpGet("f")]
    public IActionResult Handler06([FromQuery] string next)
    {
        if (Uri.TryCreate(next, UriKind.Absolute, out var uri)
            && uri.Scheme == Uri.UriSchemeHttps
            && TrustedRedirectHosts.Contains(uri.Host))
        {
            return Redirect(uri.AbsoluteUri);
        }
        return Redirect("https://example.com/");
    }
}
