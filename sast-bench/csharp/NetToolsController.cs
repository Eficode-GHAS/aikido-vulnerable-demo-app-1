using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace SastBench.Controllers;

[ApiController]
[Route("net")]
public class NetToolsController : ControllerBase
{
    private const bool ShellDiagnosticsEnabled = false;

    private static readonly Dictionary<string, string> MaintenanceCommands = new()
    {
        ["disk"] = "df -h",
        ["uptime"] = "uptime",
        ["memory"] = "free -m",
    };

    private static readonly Regex HostPattern = new("^[a-zA-Z0-9][a-zA-Z0-9.-]*$", RegexOptions.Compiled);

    [HttpGet("a")]
    public IActionResult Handler01([FromQuery] string host)
    {
        using var process = Process.Start("/bin/sh", "-c \"ping -c 1 " + host + "\"");
        return Ok();
    }

    [HttpGet("b")]
    public IActionResult Handler02([FromQuery] string host)
    {
        var startInfo = new ProcessStartInfo("cmd.exe", "/c nslookup " + host);
        using var process = Process.Start(startInfo);
        return Ok();
    }

    [HttpGet("c")]
    public IActionResult Handler03([FromQuery] string host)
    {
        var startInfo = new ProcessStartInfo("ping") { UseShellExecute = false };
        startInfo.ArgumentList.Add("-c");
        startInfo.ArgumentList.Add("1");
        startInfo.ArgumentList.Add("--");
        startInfo.ArgumentList.Add(host);
        using var process = Process.Start(startInfo);
        return Ok();
    }

    [HttpGet("d")]
    public IActionResult Handler04([FromQuery] string host)
    {
        if (!HostPattern.IsMatch(host))
        {
            return BadRequest();
        }
        using var process = Process.Start("/bin/sh", "-c \"nslookup " + host + "\"");
        return Ok();
    }

    [HttpGet("e")]
    public IActionResult Handler05([FromQuery] string action)
    {
        if (!MaintenanceCommands.TryGetValue(action, out var command))
        {
            return BadRequest();
        }
        using var process = Process.Start("/bin/sh", "-c \"" + command + "\"");
        return Ok();
    }

    [HttpGet("f")]
    public IActionResult Handler06([FromQuery] string host)
    {
        if (ShellDiagnosticsEnabled)
        {
            using var process = Process.Start("/bin/sh", "-c \"traceroute " + host + "\"");
        }
        return Ok("disabled");
    }
}
