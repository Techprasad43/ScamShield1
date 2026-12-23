package com.scamshield;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.os.Bundle;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

public class ScamListener extends NotificationListenerService {
    private static final String CHANNEL = "scam_alerts";

    @Override
    public void onNotificationPosted(StatusBarNotification sbn) {
        if (getPackageName().equals(sbn.getPackageName())) return;
        Notification n = sbn.getNotification();
        if ((n.flags & Notification.FLAG_GROUP_SUMMARY) != 0 || sbn.isOngoing()) return;

        Bundle e = n.extras;
        CharSequence body = e.getCharSequence(Notification.EXTRA_BIG_TEXT);
        if (body == null) body = e.getCharSequence(Notification.EXTRA_TEXT);
        if (body == null) return;
        CharSequence title = e.getCharSequence(Notification.EXTRA_TITLE);

        AttackChain.Event event = new AttackChain.Event(System.currentTimeMillis(), "Notification",
                title == null ? "" : title.toString(), body.toString());
        try (EventStore store = new EventStore(this)) {
            if (store.add(event) && event.result.isSuspicious()) {
                warn(event, AttackChain.find(event, store.all()).size());
            }
        }
    }

    private void warn(AttackChain.Event event, int chainSize) {
        int id = event.text.hashCode();
        Intent open = new Intent(this, MainActivity.class).putExtra("saved", event.text);
        PendingIntent tap = PendingIntent.getActivity(this, id, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(
                CHANNEL, "Scam alerts", NotificationManager.IMPORTANCE_HIGH));
        String text = "Risk " + event.result.score + "/100. " + ScamDetector.nextStep(event.result)
                + (chainSize > 1 ? " Part of a chain of " + chainSize + " messages." : "");
        nm.notify(id, new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Possible " + event.result.topic + " scam: " + event.sender)
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text + " Tap to see why."))
                .setContentIntent(tap)
                .setAutoCancel(true)
                .build());
    }
}
