@RestController
public class DocController {
    @GetMapping("/documents/{id}")
    public Document get(@PathVariable Long id) {
        return documentRepository.findById(id).get();  // VULN: bola
    }

    @PutMapping("/documents/{id}")
    public Document update(@PathVariable Long id, @RequestBody Document d) {
        d.setId(id);
        return documentRepository.save(d);
    }
}
