package local.fota.client;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** 通知のボタン（exported=false。このアプリの PendingIntent からだけ呼ばれる） */
public class ActionReceiver extends BroadcastReceiver {
    static final String INSTALL = "local.fota.client.INSTALL";
    static final String POSTPONE = "local.fota.client.POSTPONE";
    static final String REBOOT = "local.fota.client.REBOOT";
    static final String REBOOT_TONIGHT = "local.fota.client.REBOOT_TONIGHT";
    static final String REBOOT_SCHEDULED = "local.fota.client.REBOOT_SCHEDULED";
    static final String CANCEL = "local.fota.client.CANCEL";
    static final String PAUSE = "local.fota.client.PAUSE";

    @Override
    public void onReceive(Context c, Intent i) {
        String a = String.valueOf(i.getAction());
        final PendingResult pr = goAsync();
        new Thread(() -> {
            try {
                handle(c.getApplicationContext(), a);
            } finally {
                pr.finish();
            }
        }, "fota-action").start();
    }

    private static void handle(Context c, String a) {
        switch (a) {
            case INSTALL:
                Fota.cancel(c, Fota.NOTIFY_UPDATE);
                Updater.installAsync(c, false);
                break;
            case POSTPONE:
                if (!Updater.postpone(c)) {
                    Fota.notify(c, Fota.NOTIFY_UPDATE, c.getString(R.string.n_cannot_postpone_title), c.getString(R.string.n_cannot_postpone_text));
                }
                break;
            case REBOOT:
                Updater.reboot(c, "notification");
                break;
            case REBOOT_TONIGHT:
                Updater.scheduleReboot(c);
                break;
            case REBOOT_SCHEDULED:
                Updater.onScheduledReboot(c);
                break;
            case PAUSE:
                Updater.pause(c);
                break;
            case CANCEL:
                Updater.userCancel(c);
                break;
            default:
                break;
        }
    }
}
