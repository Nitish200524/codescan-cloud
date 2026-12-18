package shop.orders;

import java.sql.*;
import java.security.MessageDigest;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {
    private final OrderRepository orders;
    private final WalletService wallet;
    private final Connection conn;

    @PostMapping("/api/orders/{id}/refund")
    public ResponseEntity<?> refund(@PathVariable Long id, @RequestBody RefundRequest req, Principal principal) {
        Order order = orders.findById(id).orElseThrow();
        if (!order.getStatus().equals("DELIVERED")) {
            return ResponseEntity.badRequest().body("Not eligible");
        }
        BigDecimal amount = req.getAmount() != null ? req.getAmount() : order.getTotal();
        wallet.credit(principal.getName(), amount);
        order.setStatus("REFUNDED");
        orders.save(order);
        return ResponseEntity.ok().build();
    }

    @GetMapping("/api/customers")
    public ResultSet find(@RequestParam String name) throws SQLException {
        Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM customers WHERE name = '" + name + "'");
    }

    public String fingerprint(String data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return new String(md.digest(data.getBytes()));
    }
}
