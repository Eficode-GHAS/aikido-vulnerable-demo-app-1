using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace SastBench.Controllers;

[ApiController]
[Route("orders")]
public class OrdersController : ControllerBase
{
    private const string ConnectionString = "Server=localhost;Database=shop;Integrated Security=true;TrustServerCertificate=true";
    private const string OrdersTable = "Orders";
    private static readonly HashSet<string> SortColumns = new() { "Id", "Total", "CreatedAt" };

    private static List<string> ReadRows(SqlCommand command)
    {
        var rows = new List<string>();
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            rows.Add(Convert.ToString(reader.GetValue(0)) ?? "");
        }
        return rows;
    }

    [HttpGet("a")]
    public IActionResult Handler01([FromQuery] string customer)
    {
        using var connection = new SqlConnection(ConnectionString);
        connection.Open();
        using var command = new SqlCommand("SELECT Id, Total FROM Orders WHERE Customer = '" + customer + "'", connection);
        return Ok(ReadRows(command));
    }

    [HttpGet("b")]
    public IActionResult Handler02([FromQuery] string sort)
    {
        using var connection = new SqlConnection(ConnectionString);
        connection.Open();
        using var command = new SqlCommand($"SELECT Id, Total FROM Orders ORDER BY {sort}", connection);
        return Ok(ReadRows(command));
    }

    [HttpGet("c")]
    public IActionResult Handler03([FromQuery] string customer)
    {
        using var connection = new SqlConnection(ConnectionString);
        connection.Open();
        using var command = new SqlCommand("SELECT Id, Total FROM Orders WHERE Customer = @customer", connection);
        command.Parameters.AddWithValue("@customer", customer);
        return Ok(ReadRows(command));
    }

    [HttpGet("d")]
    public IActionResult Handler04([FromQuery] int id)
    {
        using var connection = new SqlConnection(ConnectionString);
        connection.Open();
        using var command = new SqlCommand($"SELECT Id, Total FROM Orders WHERE Id = {id}", connection);
        return Ok(ReadRows(command));
    }

    [HttpGet("e")]
    public IActionResult Handler05([FromQuery] string sort)
    {
        if (!SortColumns.Contains(sort))
        {
            return BadRequest();
        }
        using var connection = new SqlConnection(ConnectionString);
        connection.Open();
        using var command = new SqlCommand("SELECT Id, Total FROM Orders ORDER BY " + sort, connection);
        return Ok(ReadRows(command));
    }

    [HttpGet("f")]
    public IActionResult Handler06([FromQuery] string customer)
    {
        using var connection = new SqlConnection(ConnectionString);
        connection.Open();
        using var command = new SqlCommand($"SELECT Id, Total FROM {OrdersTable} WHERE Customer = @customer", connection);
        command.Parameters.AddWithValue("@customer", customer);
        return Ok(ReadRows(command));
    }
}
