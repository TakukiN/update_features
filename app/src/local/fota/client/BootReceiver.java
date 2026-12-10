package local.fota.client;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** 起動時: 定期確認の予定を張り直し、更新の結果（版が変わったか）を確かめる。 */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent i) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(i.getAction())) return;
        Updater.onBoot(c);
        if (Fota.prefs(c).getBoolean("wiped", false)) return;
        Updater.schedule(c);
    }
}
