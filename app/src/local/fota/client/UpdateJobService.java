package local.fota.client;

import android.app.job.JobParameters;
import android.app.job.JobService;

/** 定期的な更新の確認（REQ-FOTA-C01）。失敗したら指数バックオフで再試行する（C43）。 */
public class UpdateJobService extends JobService {
    @Override
    public boolean onStartJob(final JobParameters params) {
        new Thread(() -> {
            boolean ok = Updater.check(getApplicationContext(), true);
            if ("NEED_REBOOT".equals(Updater.state(this))) Updater.remindReboot(this, false);
            jobFinished(params, !ok);
        }, "fota-job").start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }
}
