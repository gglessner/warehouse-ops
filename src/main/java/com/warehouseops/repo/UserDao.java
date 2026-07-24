package com.warehouseops.repo;

import com.warehouseops.model.User;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public class UserDao {

    private final JdbcTemplate jdbc;

    public UserDao(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    private static final RowMapper<User> MAPPER = (rs, i) -> new User(
            rs.getLong("id"), rs.getString("username"), rs.getString("password_hash"),
            rs.getString("email"), rs.getString("role"));

    public User findByUsername(String username) {
        // Parameterized — no SQL injection here (auth-bypass SQLi belongs to the other sample app).
        List<User> rows = jdbc.query(
                "SELECT * FROM users WHERE username = ?", MAPPER, username);
        return rows.isEmpty() ? null : rows.get(0);
    }

    public User findById(long id) {
        List<User> rows = jdbc.query("SELECT * FROM users WHERE id = ?", MAPPER, id);
        return rows.isEmpty() ? null : rows.get(0);
    }

    /**
     * Persists the mutable profile fields. NOTE: `role` is written here too — that is what makes
     * the mass-assignment bug in AccountController exploitable (VULN #2): the controller copies
     * every JSON field it is given onto the user, and this DAO faithfully saves them.
     */
    public void update(User u) {
        jdbc.update("UPDATE users SET email = ?, role = ? WHERE id = ?",
                u.email, u.role, u.id);
    }
}
