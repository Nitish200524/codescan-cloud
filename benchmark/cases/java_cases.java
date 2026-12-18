// Benchmark corpus (Java / Spring). A line ending in a VULN marker comment must be reported with that rule on that line.
package bench;

import java.sql.*;
import java.io.*;
import java.security.MessageDigest;
import org.springframework.web.bind.annotation.*;

@RestController
public class Cases {
    private final OrderRepository orders;
    private final WalletService wallet;
    private final Connection conn;

    @GetMapping("/a")
    public ResultSet sqlConcat(@RequestParam String name) throws SQLException {
        Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'"); // VULN: sql
    }

    @GetMapping("/b")
    public ResultSet sqlPrepared(@RequestParam String name) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        return ps.executeQuery();
    }

    @GetMapping("/c")
    public ResultSet sqlInt(@RequestParam int id) throws SQLException {
        Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM users WHERE id = " + id);
    }

    @GetMapping("/d")
    public void cmd(@RequestParam String host) throws IOException {
        Runtime.getRuntime().exec("ping -c 1 " + host); // VULN: cmd
    }

    @GetMapping("/e")
    public byte[] path(@RequestParam String file) throws IOException {
        File f = new File("/srv/files/" + file); // VULN: path
        return java.nio.file.Files.readAllBytes(f.toPath());
    }

    @GetMapping("/f")
    public Object deser(HttpServletRequest request) throws Exception {
        ObjectInputStream in = new ObjectInputStream(request.getInputStream()); // VULN: pickle
        return in.readObject();
    }

    @GetMapping("/g")
    public String ssrf(@RequestParam String url) throws Exception {
        return new java.net.URL(url).getContent().toString(); // VULN: ssrf
    }

    @PostMapping("/api/orders/{id}/refund")
    public void refund(@PathVariable Long id, @RequestBody RefundRequest req, Principal principal) {
        Order order = orders.findById(id).orElseThrow(); // VULN: bola
        if (!order.getStatus().equals("DELIVERED")) throw new IllegalStateException();
        BigDecimal amount = req.getAmount() != null ? req.getAmount() : order.getTotal();
        wallet.credit(principal.getName(), amount); // VULN: amount, race
        order.setStatus("REFUNDED");
        orders.save(order);
    }

    @PostMapping("/api/orders/{id}/refund-safe")
    @Transactional
    public void refundSafe(@PathVariable Long id, @RequestBody RefundRequest req, Principal principal) {
        Order order = orders.findByIdAndUserId(id, principal.getName()).orElseThrow();
        BigDecimal amount = req.getAmount();
        if (amount.signum() <= 0 || amount.compareTo(order.getTotal()) > 0) throw new IllegalArgumentException();
        int n = orders.markRefundedIfDelivered(id);
        if (n != 1) throw new IllegalStateException();
        wallet.credit(principal.getName(), amount);
    }

    public String md5(String s) throws Exception {
        return new String(MessageDigest.getInstance("MD5").digest(s.getBytes())); // VULN: hash
    }

    public String sha(String s) throws Exception {
        return new String(MessageDigest.getInstance("SHA-256").digest(s.getBytes()));
    }

    public Cipher ecb() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding"); // VULN: crypto
    }

    String password = "Sup3rS3cret!"; // VULN: secret

    boolean check(String token, String supplied) {
        return token.equals(supplied); // VULN: timing
    }
}
