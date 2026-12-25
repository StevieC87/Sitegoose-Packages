package com.sitegoose.android;

import org.json.JSONException;
import org.json.JSONObject;

/** What the client needs of the phone. The tests bring their own. */
interface Phone {
    long now();

    JSONObject device() throws JSONException;

    /** Runs on the client's one thread, after what is already waiting there. */
    void post(Runnable work);

    /** The same, later. The answer cancels it. */
    Runnable later(Runnable work, long ms);

    /** Answers on the client's thread. */
    void send(String url, String body, Reply reply);

    /** Null when there is none. */
    String read(String key);

    /** A null value removes it. */
    void write(String key, String value);

    void log(String text);

    interface Reply {
        /** Status 0: there was no answer. */
        void answered(int status, int retryAfterSeconds);
    }
}
