package com.sitegoose.android;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** An order. */
public final class Purchase {
    final Map<String, Object> fields = new HashMap<>();
    private final Map<String, Object> properties = new HashMap<>();
    private final List<Map<String, Object>> items = new ArrayList<>();

    /** The amount paid, in a currency like "EUR". */
    public Purchase(double amount, String currency) {
        put("amount", amount);
        put("currency", currency);
    }

    /** Your own order number, so the same order sent twice counts once. */
    public Purchase orderId(String orderId) {
        return put("transaction_id", orderId);
    }

    public Purchase coupon(String coupon) {
        return put("coupon", coupon);
    }

    public Purchase subtotal(double subtotal) {
        return put("subtotal", subtotal);
    }

    public Purchase discount(double discount) {
        return put("discount", discount);
    }

    public Purchase shipping(double shipping) {
        return put("shipping", shipping);
    }

    public Purchase tax(double tax) {
        return put("tax", tax);
    }

    /** One line of the order: price is for one of them. */
    public Purchase item(String name, int quantity, double price) {
        return item(name, null, quantity, price);
    }

    public Purchase item(String name, String sku, int quantity, double price) {
        Map<String, Object> item = new HashMap<>();
        item.put("name", name);
        item.put("sku", sku);
        item.put("quantity", quantity);
        item.put("price", price);
        items.add(item);
        return put("items", items);
    }

    /** Text, a number or a boolean. */
    public Purchase property(String name, Object value) {
        properties.put(name, value);
        return put("properties", properties);
    }

    private Purchase put(String name, Object value) {
        fields.put(name, value);
        return this;
    }
}
