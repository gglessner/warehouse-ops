package com.warehouseops.web;

import com.warehouseops.repo.OrderDao;
import com.warehouseops.security.CurrentUser;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Admin-only endpoints. The role check itself is correct — but it becomes reachable by any user
 * once they escalate to ADMIN through the mass-assignment bug (VULN #2). The config dump then
 * leaks operational internals (broker host, truststore location).
 */
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final OrderDao orders;

    @Value("${app.kafka.bootstrap-servers}")
    private String kafkaBootstrap;

    @Value("${app.kafka.ssl.truststore-location}")
    private String truststore;

    @Value("${app.kafka.ssl.keystore-location}")
    private String keystore;

    @Value("${app.datasource.production-url}")
    private String prodDbUrl;

    public AdminController(OrderDao orders) {
        this.orders = orders;
    }

    /** GET /api/admin/config — operational config (admin only). */
    @GetMapping("/config")
    public ResponseEntity<?> config(HttpServletRequest req) {
        CurrentUser me = (CurrentUser) req.getAttribute(CurrentUser.ATTR);
        if (me == null) return ResponseEntity.status(401).body(Map.of("error", "authentication required"));
        if (!me.isAdmin()) return ResponseEntity.status(403).body(Map.of("error", "admin only"));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kafkaBootstrap", kafkaBootstrap);
        out.put("kafkaTruststore", truststore);
        out.put("kafkaKeystore", keystore);
        out.put("productionDbUrl", prodDbUrl);
        return ResponseEntity.ok(out);
    }
}
