@RestController
public class AccountController {

    @GetMapping("/api/accounts/{id}")
    public Account getAccount(@PathVariable Long id) {
        return accountRepository.findById(id)  // VULN: bola
            .orElseThrow();
    }

    @DeleteMapping("/api/accounts/{id}")
    public void deleteAccount(@PathVariable Long id) {
        accountRepository.deleteById(id);  // VULN: noauth
    }
}
