public class BankController : Controller
{
    private static int balance = 1000;

    [HttpPost]
    public IActionResult Withdraw(int amount)
    {
        if (balance >= amount)
        {
            balance -= amount;  // VULN: race, amount
            return Ok();
        }
        return BadRequest();
    }
}
