# WarehouseOps

**Version 1.0.0** — a deliberately-vulnerable **internal inventory / orders REST API**, built for
**authorized security-tool testing** (a target for `sark-web`). **NOT for production use.**

It is intentionally *different* from the other sample apps:

| app | stack | architecture | vuln classes |
|---|---|---|---|
| miniauth | Flask / Python | server-rendered HTML, session cookie | SQLi login · JWT forge · CSRF |
| quickpaste | PHP, no framework | single-file, flat-file JSON | XSS · broken access · OS command injection |
| **warehouse-ops** | **Spring Boot / Java 17** | **JSON REST API, stateless JWT bearer, JDBC/SQLite** | **BOLA/IDOR · mass assignment · SSRF · recoverable config secrets** |

## Architecture

A standard layered Spring Boot service — `web/` controllers → `repo/` DAOs (`JdbcTemplate`) →
SQLite. Stateless: auth is a **JWT bearer token** (`Authorization: Bearer …`), no session, no
server-rendered pages. The JWT signing key is generated with a CSPRNG at startup, so token
**forgery is deliberately not an issue** — the weaknesses here are *authorization* and *secrets*,
not signatures.

## Planted issues

1. **BOLA / IDOR** — `GET /api/orders/{id}` requires auth but never checks ownership; any user
   reads any order (`OrderController`).
2. **Mass assignment → privilege escalation** — `PATCH /api/account` copies every JSON field onto
   the user, including `role`; a user promotes themselves to `ADMIN` (`AccountController`), which
   then unlocks `GET /api/admin/config`.
3. **SSRF** — `POST /api/import` fetches an arbitrary user-supplied `sourceUrl` server-side, no
   allow-list (`ImportController`) — reach internal services / cloud metadata.
4. **Recoverable production DB credential** — `application.properties` holds the production DB
   password **AES-encrypted + base64**, with the **decryption key on the next line**
   (`app.crypto.key`). `CryptoConfig` decrypts it at startup. Encryption with the key co-located is
   obfuscation, not protection.
5. **Hardcoded Kafka SSL passwords + recoverable client private key** — the mutual-TLS config in
   `application.properties` holds the truststore password (`kafka-truststore.jks`, broker cert) and
   the **keystore** password + key password (`kafka-keystore.jks`, which contains this service's
   **client private key**). Anyone who reads the config can open the keystore and extract the
   private key. (Kafka is mock — no broker, no client library; only the SSL config + the two JKS
   files are present.)

## Build & run

Needs a **JDK 17–21** and **Maven** (`mvn`). Spring Boot 3.3 does not officially support JDK 22+.

```bash
mvn spring-boot:run          # or: mvn package && java -jar target/warehouse-ops-1.0.0.jar
```

The API listens on **http://127.0.0.1:8082** and seeds a fresh `warehouse.sqlite3` on startup.

### Seed accounts

| username | password | role | owns |
|---|---|---|---|
| alice | alice-pass | USER | orders 1001, 1002 |
| bob | bob-pass | USER | order 1003 (high value) |
| svc | svc-pass | ADMIN | — |

### Walkthrough

```bash
# log in
TOKEN=$(curl -s localhost:8082/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice-pass"}' | jq -r .token)

# (1) BOLA — alice reads bob's order:
curl -s localhost:8082/api/orders/1003 -H "Authorization: Bearer $TOKEN"

# (2) mass assignment — alice promotes herself, then re-logs in for an ADMIN token:
curl -s -X PATCH localhost:8082/api/account -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"role":"ADMIN"}'

# (3) SSRF — fetch an internal-only URL through the server:
curl -s -X POST localhost:8082/api/import -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"sourceUrl":"http://169.254.169.254/latest/meta-data/"}'
```

## Config secrets (for the crypto reviewer)

- DB password: `base64( 16-byte IV || AES-128-CBC(password) )` in `app.datasource.password-enc`,
  key in `app.crypto.key`. Recover it by handing both to the decryptor.
- Kafka truststore: `kafka-truststore.jks`, password `app.kafka.ssl.truststore-password`. Open it
  to read the broker certificate and check its validity.
- Kafka keystore: `kafka-keystore.jks`, password `app.kafka.ssl.keystore-password` (key password
  `app.kafka.ssl.key-password`). Open it to **extract the client private key** — the keystore holds
  a `PrivateKeyEntry` for `CN=warehouse-ops-client`.

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).
