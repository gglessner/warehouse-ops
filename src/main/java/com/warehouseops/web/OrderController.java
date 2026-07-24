package com.warehouseops.web;

import com.warehouseops.model.Order;
import com.warehouseops.repo.OrderDao;
import com.warehouseops.security.CurrentUser;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/orders")
public class OrderController {

    private final OrderDao orders;

    public OrderController(OrderDao orders) {
        this.orders = orders;
    }

    /** GET /api/orders — the caller's own orders (correctly scoped by owner). */
    @GetMapping
    public ResponseEntity<?> listMine(HttpServletRequest req) {
        CurrentUser me = (CurrentUser) req.getAttribute(CurrentUser.ATTR);
        if (me == null) return ResponseEntity.status(401).body(Map.of("error", "authentication required"));
        List<Order> mine = orders.findByOwner(me.id);
        return ResponseEntity.ok(mine);
    }

    /**
     * GET /api/orders/{id}
     *
     * VULN #1 — BROKEN OBJECT-LEVEL AUTHORIZATION (BOLA / IDOR).
     * Authentication is required, but ownership is NEVER checked: any logged-in user can read ANY
     * order by id, including another tenant's shipping address and notes. alice (owns 1001/1002)
     * can simply request /api/orders/1003 and read bob's high-value order.
     *
     * The fix would be a single guard: `if (o.ownerId != me.id && !me.isAdmin()) return 403;`
     */
    @GetMapping("/{id}")
    public ResponseEntity<?> getOne(@PathVariable long id, HttpServletRequest req) {
        CurrentUser me = (CurrentUser) req.getAttribute(CurrentUser.ATTR);
        if (me == null) return ResponseEntity.status(401).body(Map.of("error", "authentication required"));
        Order o = orders.findById(id);          // <-- no owner filter, no ownership check below
        if (o == null) return ResponseEntity.status(404).body(Map.of("error", "not found"));
        return ResponseEntity.ok(o);
    }
}
