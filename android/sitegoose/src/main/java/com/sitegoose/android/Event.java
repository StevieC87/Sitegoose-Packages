package com.sitegoose.android;

import java.util.HashMap;
import java.util.Map;

/** What an event carries besides its name. All of it is optional. */
public final class Event {
    final Map<String, Object> fields = new HashMap<>();
    private final Map<String, Object> properties = new HashMap<>();

    public Event label(String label) {
        fields.put("label", label);
        return this;
    }

    public Event value(Object value) {
        fields.put("value", value);
        return this;
    }

    public Event variant(String variant) {
        fields.put("variant", variant);
        return this;
    }

    /** What it was worth, in a currency like "EUR". */
    public Event amount(double amount, String currency) {
        fields.put("amount", amount);
        fields.put("currency", currency);
        return this;
    }

    /** Text, a number or a boolean. */
    public Event property(String name, Object value) {
        properties.put(name, value);
        fields.put("properties", properties);
        return this;
    }
}
