package com.sitegoose.android;

import java.lang.reflect.Array;
import java.util.Collection;
import java.util.Map;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** The app's own values, copied into JSON as they are now: the app may change them later. */
final class Json {
    private static final int DEPTH_MAX = 20;

    private Json() {}

    static JSONObject copy(Map<?, ?> from) throws JSONException {
        return copy(from, 0);
    }

    private static JSONObject copy(Map<?, ?> from, int depth) throws JSONException {
        JSONObject to = new JSONObject();
        for (Map.Entry<?, ?> entry : from.entrySet()) {
            if (entry.getValue() != null) to.put(String.valueOf(entry.getKey()), value(entry.getValue(), depth));
        }
        return to;
    }

    private static Object value(Object from, int depth) throws JSONException {
        // Something that holds itself would never end.
        if (depth > DEPTH_MAX) throw new JSONException("nested too deep");
        if (from == null) return JSONObject.NULL;
        if (from instanceof Number) {
            double number = ((Number) from).doubleValue();
            if (Double.isNaN(number) || Double.isInfinite(number)) throw new JSONException("not a number");
            return from;
        }
        if (from instanceof Boolean || from instanceof String) return from;
        if (from instanceof CharSequence || from instanceof Character || from instanceof Enum) return from.toString();
        if (from instanceof Map) return copy((Map<?, ?>) from, depth + 1);
        JSONArray list = new JSONArray();
        if (from instanceof Collection) {
            for (Object item : (Collection<?>) from) list.put(value(item, depth + 1));
            return list;
        }
        if (from.getClass().isArray()) {
            for (int i = 0; i < Array.getLength(from); i++) list.put(value(Array.get(from, i), depth + 1));
            return list;
        }
        throw new JSONException(from.getClass().getName() + " isn't text, a number or a boolean");
    }
}
