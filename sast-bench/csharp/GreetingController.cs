using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Mvc;

namespace SastBench.Controllers;

[ApiController]
[Route("greet")]
public class GreetingController : ControllerBase
{
    [HttpGet("a")]
    public IActionResult Handler01([FromQuery] string name)
    {
        return Content("<h1>Hello " + name + "</h1>", "text/html");
    }

    [HttpGet("b")]
    public IActionResult Handler02([FromQuery] string q)
    {
        return new ContentResult { Content = $"<div>Results for {q}</div>", ContentType = "text/html" };
    }

    [HttpGet("c")]
    public IActionResult Handler03([FromQuery] string name)
    {
        return Content("<h1>Hello " + HtmlEncoder.Default.Encode(name) + "</h1>", "text/html");
    }

    [HttpGet("d")]
    public IActionResult Handler04([FromQuery] string name)
    {
        return Ok(new { greeting = "Hello", name });
    }

    [HttpGet("e")]
    public IActionResult Handler05([FromQuery] string name)
    {
        return Content("Hello " + name, "text/plain");
    }

    [HttpGet("f")]
    public IActionResult Handler06([FromQuery] int page)
    {
        return Content($"<p>Page {page}</p>", "text/html");
    }
}
