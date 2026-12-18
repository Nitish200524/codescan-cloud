// Benchmark corpus (C# / ASP.NET Core). A line ending in a VULN marker comment must be reported with that rule on that line.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[Authorize]
[ApiController]
public class CasesController : ControllerBase
{
    private readonly AppDb db;
    private readonly IWallet wallet;

    [HttpGet("a")]
    public IActionResult SqlConcat([FromQuery] string name)
    {
        var cmd = new SqlCommand("SELECT * FROM Customers WHERE Name = '" + name + "'", conn); // VULN: sql
        return Ok(cmd.ExecuteReader());
    }

    [HttpGet("b")]
    public IActionResult SqlParam([FromQuery] string name)
    {
        var cmd = new SqlCommand("SELECT * FROM Customers WHERE Name = @n", conn);
        cmd.Parameters.AddWithValue("@n", name);
        return Ok(cmd.ExecuteReader());
    }

    [HttpGet("c")]
    public IActionResult Cmd([FromQuery] string host)
    {
        Process.Start("ping", "-n 1 " + host); // VULN: cmd
        return Ok();
    }

    [HttpGet("d")]
    public IActionResult Read([FromQuery] string name)
    {
        return Ok(System.IO.File.ReadAllText("/srv/files/" + name)); // VULN: path
    }

    [HttpGet("e")]
    public IActionResult Go([FromQuery] string next)
    {
        return Redirect(next); // VULN: redirect
    }

    [HttpGet("f")]
    public IActionResult Deser()
    {
        var f = new BinaryFormatter(); // VULN: pickle
        return Ok(f.Deserialize(Request.Body));
    }

    [HttpPost("api/orders/{id}/refund")]
    public async Task<IActionResult> Refund(Guid id, [FromBody] RefundRequest req)
    {
        var order = await db.Orders.FindAsync(id); // VULN: bola
        if (order.Status != "delivered") return BadRequest();
        var amount = req.Amount ?? order.Total;
        await wallet.Credit(User.Identity.Name, amount); // VULN: amount, race
        order.Status = "refunded";
        await db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("api/orders/{id}/refund-safe")]
    public async Task<IActionResult> RefundSafe(Guid id, [FromBody] RefundRequest req)
    {
        var userId = User.FindFirst("sub").Value;
        var order = await db.Orders.FirstOrDefaultAsync(o => o.Id == id && o.UserId == userId);
        if (order == null) return NotFound();
        var amount = req.Amount;
        if (amount <= 0 || amount > order.Total) return BadRequest();
        var n = await db.Orders.Where(o => o.Id == id && o.Status == "delivered").ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, "refunded"));
        if (n != 1) return Conflict();
        await wallet.Credit(userId, amount);
        return Ok();
    }

    public string Md5(string s) => Convert.ToHexString(MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(s))); // VULN: hash

    public string Sha(string s) => Convert.ToHexString(SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes(s)));

    private const string Password = "Pr0d-S3cret-Value"; // VULN: secret
}
