package com.warehouseops.config;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/**
 * Decrypts the production database password at startup.
 *
 * VULN #4 (recoverable credential): the password is stored encrypted — which looks responsible —
 * but the AES key that decrypts it sits on the next line of the SAME properties file
 * (`app.crypto.key`). Anyone who reads the config (or this class) recovers the production DB
 * password. Encryption with the key co-located is obfuscation, not protection.
 *
 * Scheme: base64( 16-byte IV || AES-128-CBC(password, PKCS5) ). The IV is prepended to the
 * ciphertext — the exact shape SecretDecoderRing's AES module recovers by guessing a 16-byte IV.
 */
@Component
public class CryptoConfig {

    private static final Logger log = LoggerFactory.getLogger(CryptoConfig.class);

    @Value("${app.datasource.password-enc}")
    private String encryptedPassword;

    @Value("${app.crypto.key}")
    private String aesKey;

    @Value("${app.datasource.username}")
    private String dbUser;

    @Value("${app.datasource.production-url}")
    private String prodUrl;

    private String decryptedPassword;

    @PostConstruct
    void init() {
        this.decryptedPassword = decrypt(encryptedPassword, aesKey);
        // Realistic: the recovered credential is used to describe the production connection.
        log.info("Production datastore configured: {} as user '{}'", prodUrl, dbUser);
    }

    /** The recovered production DB password (used wherever a real deployment would connect out). */
    public String getDatabasePassword() {
        return decryptedPassword;
    }

    static String decrypt(String b64, String key) {
        try {
            byte[] blob = Base64.getDecoder().decode(b64);
            byte[] iv = Arrays.copyOfRange(blob, 0, 16);
            byte[] ct = Arrays.copyOfRange(blob, 16, blob.length);
            SecretKeySpec keySpec = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "AES");
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, keySpec, new IvParameterSpec(iv));
            return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("failed to decrypt datasource password", e);
        }
    }
}
