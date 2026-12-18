// Held-out cases (C#), written after the rules were tuned.
public class HoldoutController : ControllerBase
{
    [HttpGet("q")]
    public IActionResult Query([FromQuery] string name)
    {
        var cmd = new SqlCommand($"SELECT * FROM Items WHERE Name = '{name}'", conn); // VULN: sql
        return Ok(cmd.ExecuteReader());
    }

    [HttpPost("save")]
    public IActionResult Save([FromQuery] string name, [FromBody] string data)
    {
        System.IO.File.WriteAllText(Path.Combine(root, name), data); // VULN: path
        return Ok();
    }

    public string NewId() => Guid.NewGuid().ToString();
}
