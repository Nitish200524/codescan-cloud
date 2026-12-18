// Held-out cases (Java), written after the rules were tuned.
import java.io.*;
import java.nio.file.*;
import javax.xml.parsers.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class Holdout {
    private final JdbcTemplate jdbc;
    private final DocumentRepository docs;

    @GetMapping("/find")
    public Object find(@RequestParam String name) {
        return jdbc.queryForList("SELECT * FROM items WHERE name = '" + name + "'"); // VULN: sql
    }

    @GetMapping("/find2")
    public Object find2(@RequestParam String name) {
        return jdbc.queryForList("SELECT * FROM items WHERE name = ?", name);
    }

    @GetMapping("/file")
    public byte[] file(@RequestParam String name) throws IOException {
        return Files.readAllBytes(Paths.get("/srv/files", name)); // VULN: path
    }

    @PostMapping("/exec")
    public void exec(@RequestParam String cmd) throws IOException {
        new ProcessBuilder("sh", "-c", cmd).start(); // VULN: cmd
    }

    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/admin/docs/{id}")
    public Object adminDoc(@PathVariable Long id) {
        return docs.findById(id).orElseThrow();
    }

    public Object parse(InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance(); // VULN: xxe
        return f.newDocumentBuilder().parse(in);
    }

    public Object parseSafe(InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(in);
    }
}
