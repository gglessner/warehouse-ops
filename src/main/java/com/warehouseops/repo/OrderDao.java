package com.warehouseops.repo;

import com.warehouseops.model.Order;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public class OrderDao {

    private final JdbcTemplate jdbc;

    public OrderDao(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    private static final RowMapper<Order> MAPPER = (rs, i) -> new Order(
            rs.getLong("id"), rs.getLong("owner_id"), rs.getString("sku"),
            rs.getInt("quantity"), rs.getString("ship_to_address"),
            rs.getString("note"), rs.getString("status"));

    /** Fetch by id ONLY — no owner filter. The controller is responsible for authorization,
     *  and (VULN #1) it isn't. */
    public Order findById(long id) {
        List<Order> rows = jdbc.query("SELECT * FROM orders WHERE id = ?", MAPPER, id);
        return rows.isEmpty() ? null : rows.get(0);
    }

    public List<Order> findByOwner(long ownerId) {
        return jdbc.query("SELECT * FROM orders WHERE owner_id = ? ORDER BY id", MAPPER, ownerId);
    }
}
