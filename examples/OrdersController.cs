using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[Authorize]
[ApiController]
public class OrdersController : ControllerBase
{
    private readonly AppDb db;
    private readonly IWallet wallet;

    [HttpPost("api/orders/{id}/refund")]
    public async Task<IActionResult> Refund(Guid id, [FromBody] RefundRequest req)
    {
        var order = await db.Orders.FindAsync(id);
        if (order.Status != "delivered") return BadRequest("Not eligible");
        var amount = req.Amount ?? order.Total;
        await wallet.Credit(User.Identity.Name, amount);
        order.Status = "refunded";
        await db.SaveChangesAsync();
        return Ok();
    }

    [HttpGet("api/customers")]
    public IActionResult Find([FromQuery] string name)
    {
        var cmd = new SqlCommand("SELECT * FROM Customers WHERE Name = '" + name + "'", conn);
        return Ok(cmd.ExecuteReader());
    }
}
