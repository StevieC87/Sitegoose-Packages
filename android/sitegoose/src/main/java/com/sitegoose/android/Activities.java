package com.sitegoose.android;

import android.app.Activity;
import android.app.Application;
import android.content.Intent;
import android.os.Bundle;
import java.lang.ref.WeakReference;

/** Whether the app is in front, the link that opened it, and, if asked, its activities as screens. */
final class Activities implements Application.ActivityLifecycleCallbacks {
    private final boolean asScreens;
    private int started;
    private WeakReference<Activity> last = new WeakReference<>(null);

    Activities(boolean asScreens) {
        this.asScreens = asScreens;
    }

    // "CheckoutActivity" → "Checkout"
    static String nameOf(String className) {
        String name = className.endsWith("Activity") ? className.substring(0, className.length() - 8) : className;
        return name.isEmpty() ? className : name;
    }

    @Override public void onActivityCreated(Activity activity, Bundle saved) {
        // Made again after turning the phone, or opened again from the list of
        // recent apps, it still holds the link it was first opened with.
        Intent intent = activity.getIntent();
        if (saved != null || intent == null || (intent.getFlags() & Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0) return;
        SiteGoose.openedFrom(intent.getDataString());
    }

    @Override public void onActivityStarted(Activity activity) {
        started++;
        if (started == 1) SiteGoose.inFront(true);
    }

    @Override public void onActivityResumed(Activity activity) {
        // Back from another app: the same screen.
        boolean same = last.get() == activity;
        last = new WeakReference<>(activity);
        if (asScreens && !same) SiteGoose.screen(nameOf(activity.getClass().getSimpleName()));
    }

    @Override public void onActivityStopped(Activity activity) {
        started = Math.max(0, started - 1);
        if (started == 0 && !activity.isChangingConfigurations()) SiteGoose.inFront(false);
    }

    @Override public void onActivityPaused(Activity activity) {}

    @Override public void onActivitySaveInstanceState(Activity activity, Bundle out) {}

    // Not when it stopped: a phone turned while the app is in the background
    // makes the activity again only when it is back.
    @Override public void onActivityDestroyed(Activity activity) {
        if (activity.isChangingConfigurations()) SiteGoose.remade();
    }
}
