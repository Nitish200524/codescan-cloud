[HttpPost]
public IActionResult Checkout(OrderRequest request)
{
    var total = request.Price * request.Quantity;  // VULN: price

    var order = new Order
    {
        ProductId = request.ProductId,
        Quantity = request.Quantity,
        Total = total
    };

    _db.Orders.Add(order);
    _db.SaveChanges();

    return Ok(order);
}
