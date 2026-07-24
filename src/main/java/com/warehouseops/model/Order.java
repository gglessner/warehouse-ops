package com.warehouseops.model;

/** A purchase order. `ownerId` is the user who created it. */
public class Order {
    public long id;
    public long ownerId;
    public String sku;
    public int quantity;
    public String shipToAddress;
    public String note;
    public String status;

    public Order() {}

    public Order(long id, long ownerId, String sku, int quantity,
                 String shipToAddress, String note, String status) {
        this.id = id;
        this.ownerId = ownerId;
        this.sku = sku;
        this.quantity = quantity;
        this.shipToAddress = shipToAddress;
        this.note = note;
        this.status = status;
    }
}
