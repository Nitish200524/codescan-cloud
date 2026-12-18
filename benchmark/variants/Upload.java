@RestController
public class UploadController {
    @PostMapping("/upload")
    public String upload(@RequestParam("file") MultipartFile file) throws IOException {
        file.transferTo(new File("/var/www/uploads/" + file.getOriginalFilename()));  // VULN: upload, path
        return "ok";
    }
}
