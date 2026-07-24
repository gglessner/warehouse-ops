package com.warehouseops;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;

/**
 * WarehouseOps — a deliberately-vulnerable internal inventory/orders REST API, for authorized
 * security-tool testing. NOT for production use.
 *
 * Architecture: Spring Boot 3 (Java 17), JSON REST API, stateless JWT bearer auth, plain JDBC
 * over SQLite. No server-rendered HTML, no session cookies — deliberately different from the
 * Flask+templates and PHP flat-file sample apps.
 *
 * Planted issues (see the annotated controllers/config):
 *   1. BOLA / IDOR            — GET /api/orders/{id} returns any order, no ownership check.
 *   2. Mass assignment        — PATCH /api/account binds the whole JSON body onto the user,
 *                               including the `role` field -> privilege escalation.
 *   3. SSRF                   — POST /api/import fetches a user-supplied URL server-side.
 *   4. Recoverable DB secret  — production DB password is AES-encrypted in application.properties
 *                               with the key on the very next line (CryptoConfig).
 *   5. Hardcoded keystore pw  — the Kafka SSL truststore password is in application.properties,
 *                               next to the .jks itself.
 *
 * DataSourceAutoConfiguration is excluded so we build the SQLite DataSource ourselves and keep
 * the production credential handling explicit (CryptoConfig / DataSourceConfig).
 */
@SpringBootApplication(exclude = {DataSourceAutoConfiguration.class})
public class WarehouseOpsApplication {
    public static void main(String[] args) {
        SpringApplication.run(WarehouseOpsApplication.class, args);
    }
}
