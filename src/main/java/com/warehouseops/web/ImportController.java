package com.warehouseops.web;

import com.warehouseops.security.CurrentUser;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/import")
public class ImportController {

    @Value("${app.import.timeout-ms:4000}")
    private int timeoutMs;

    /**
     * POST /api/import  {"sourceUrl":"https://supplier.example.com/feed.csv"}
     *
     * VULN #3 — SERVER-SIDE REQUEST FORGERY (SSRF).
     * "Import an inventory feed from a supplier URL" fetches an ARBITRARY user-supplied URL from
     * the server, with no allow-list and no scheme/host restriction. A caller can point it at
     * internal-only services or the cloud metadata endpoint —
     * {"sourceUrl":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"} — and the
     * response body is handed straight back, exfiltrating internal data.
     *
     * The fix: resolve the host and reject private/link-local/loopback ranges, restrict the scheme
     * to http(s), and ideally allow-list supplier domains.
     */
    @PostMapping
    public ResponseEntity<?> importFeed(@RequestBody Map<String, String> body, HttpServletRequest req) {
        CurrentUser me = (CurrentUser) req.getAttribute(CurrentUser.ATTR);
        if (me == null) return ResponseEntity.status(401).body(Map.of("error", "authentication required"));

        String sourceUrl = body.getOrDefault("sourceUrl", "");
        if (sourceUrl.isEmpty()) return ResponseEntity.badRequest().body(Map.of("error", "sourceUrl required"));

        try {
            // No scheme restriction either — http(s), and also file:// / ftp:// / jar:// via the
            // JDK's URL handlers, so the SSRF doubles as a local-file read
            // ({"sourceUrl":"file:///etc/passwd"}).
            URLConnection conn = URI.create(sourceUrl).toURL().openConnection();
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            Integer code = null;
            InputStream is;
            if (conn instanceof HttpURLConnection http) {
                http.setRequestMethod("GET");
                code = http.getResponseCode();
                is = code >= 400 ? http.getErrorStream() : http.getInputStream();
            } else {
                is = conn.getInputStream();          // file://, ftp://, …
            }
            String preview = "";
            if (is != null) {
                byte[] buf = is.readNBytes(4096);        // first 4 KB of the fetched resource
                preview = new String(buf, StandardCharsets.UTF_8);
                is.close();
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("fetched", sourceUrl);
            out.put("status", code);
            out.put("preview", preview);
            return ResponseEntity.ok(out);
        } catch (Exception e) {
            return ResponseEntity.status(502).body(Map.of("error", "fetch failed: " + e.getMessage()));
        }
    }
}
