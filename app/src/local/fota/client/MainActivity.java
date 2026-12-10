package local.fota.client;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.os.Bundle;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.PopupMenu;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * 画面（UI/UX 2.1）。
 *  - 最初の画面は「今どうなっているか」と「次に押すもの」だけ。詳しい情報は「詳しく」と右上のメニューへ（UT-C01〜C03）
 *  - 文言はすべてリソース（英語・日本語）。端末の言語に従う（UT-C05）
 *  - ライト／ダークは端末に従う（UT-C19）。文字は sp、ボタンは高さ 56dp 以上（手袋・拡大文字: UT-C18）
 *  - 状態の題名は読み上げの対象（accessibilityLiveRegion）。アイコンには説明をつける
 */
public class MainActivity extends Activity {
    private static final String MAIN = "main";
    private String page = MAIN;
    private LinearLayout body;
    private TextView barTitle;
    private ImageButton back;
    private ScrollView scroll;
    private boolean detailsOpen = false;
    private OnBackInvokedCallback backCallback;
    private final Runnable refresh = this::refreshOrRender;

    // 進み具合だけが変わったときは、画面を作り直さずに数字とバーだけ書き換える。
    // 作り直すと、押している途中のボタンが差し替わってタップが消え、読み上げの位置も先頭へ戻る
    private ProgressBar livePb;
    private TextView liveSub;
    private String liveKey;

    private String screenKey() {
        android.content.SharedPreferences p = Fota.prefs(this);
        JSONObject rel = Updater.pending(this);
        return page + "|" + Updater.state(this) + "|" + (rel == null ? "" : rel.optString("id")) + "|" + p.getString("enrollStatus", "")
                + "|" + p.getString("lastCheckError", "") + "|" + Updater.checking;
    }

    private void refreshOrRender() {
        String st = Updater.state(this);
        if (livePb != null && MAIN.equals(page) && screenKey().equals(liveKey) && ("DOWNLOADING".equals(st) || "APPLYING".equals(st))) {
            JSONObject rel = Updater.pending(this);
            long size = rel == null ? 1 : Math.max(1, rel.optLong("size"));
            if ("DOWNLOADING".equals(st)) {
                livePb.setProgress((int) (Updater.downloaded * 100 / size));
                if (liveSub != null) liveSub.setText(getString(R.string.st_downloading_sub, Fota.size(this, Updater.downloaded), Fota.size(this, size)));
            } else {
                livePb.setProgress(Math.round(Updater.enginePercent * 100));
                if (liveSub != null) liveSub.setText(getString(R.string.st_installing_sub, Math.round(Updater.enginePercent * 100)));
            }
            return;
        }
        render();
    }

    // ---------------- 生成 ----------------

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        if (b != null) page = b.getString("page", MAIN);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setFitsSystemWindows(true);

        LinearLayout bar = new LinearLayout(this);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(4), dp(4), dp(4), dp(4));
        back = iconButton(R.drawable.ic_back, R.string.nav_back);
        back.setOnClickListener(v -> go(MAIN));
        bar.addView(back);
        barTitle = new TextView(this);
        barTitle.setTextSize(20);
        barTitle.setTextColor(color(R.color.on_surface));
        barTitle.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        barTitle.setPadding(dp(12), 0, 0, 0);
        barTitle.setAccessibilityHeading(true);
        bar.addView(barTitle, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        ImageButton more = iconButton(R.drawable.ic_more, R.string.menu_more);
        more.setOnClickListener(this::menu);
        bar.addView(more);
        root.addView(bar);

        scroll = new ScrollView(this);
        body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(16), dp(0), dp(16), dp(20));
        scroll.addView(body);
        root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(root);

        if (Fota.prefs(this).getBoolean("wiped", false)) Fota.prefs(this).edit().remove("wiped").apply();
        Fota.ensureChannel(this);
        Updater.bindEngine(getApplicationContext());
        Updater.schedule(this);
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, 1);
        }
        // 開いたら確認する（最後の確認から 1 分以上たっていれば）
        if (!Updater.busy(Updater.state(this)) && System.currentTimeMillis() - Fota.prefs(this).getLong("lastContact", 0) > 60_000L) {
            Updater.checkAsync(this, false);
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putString("page", page);
    }

    @Override
    protected void onResume() {
        super.onResume();
        Updater.LISTENERS.add(refresh);
        render();
    }

    @Override
    protected void onPause() {
        Updater.LISTENERS.remove(refresh);
        super.onPause();
    }

    private void menu(View anchor) {
        PopupMenu m = new PopupMenu(this, anchor);
        m.getMenu().add(0, 1, 0, R.string.menu_history);
        m.getMenu().add(0, 2, 1, R.string.menu_settings);
        m.getMenu().add(0, 3, 2, R.string.menu_info);
        m.getMenu().add(0, 4, 3, R.string.menu_diagnostics);
        m.setOnMenuItemClickListener(it -> {
            go(new String[]{MAIN, "history", "settings", "info", "diagnostics"}[it.getItemId()]);
            return true;
        });
        m.show();
    }

    private void go(String p) {
        page = p;
        scroll.scrollTo(0, 0);
        render();
    }

    /** 下位の画面では「戻る」で最初の画面へ（Android 13 以降の予測型「戻る」にも対応） */
    private void updateBack() {
        boolean sub = !MAIN.equals(page);
        back.setVisibility(sub ? View.VISIBLE : View.GONE);
        barTitle.setPadding(sub ? dp(4) : dp(12), 0, 0, 0);
        if (Build.VERSION.SDK_INT < 33) return;
        OnBackInvokedDispatcher d = getOnBackInvokedDispatcher();
        if (sub && backCallback == null) {
            backCallback = () -> go(MAIN);
            d.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, backCallback);
        } else if (!sub && backCallback != null) {
            d.unregisterOnBackInvokedCallback(backCallback);
            backCallback = null;
        }
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (!MAIN.equals(page)) go(MAIN); else super.onBackPressed();
    }

    private void render() {
        body.removeAllViews();
        livePb = null;
        liveSub = null;
        liveKey = screenKey();
        updateBack();
        switch (page) {
            case "history": barTitle.setText(R.string.menu_history); history(); break;
            case "settings": barTitle.setText(R.string.menu_settings); settings(); break;
            case "info": barTitle.setText(R.string.menu_info); info(); break;
            case "diagnostics": barTitle.setText(R.string.menu_diagnostics); diagnostics(null); break;
            default: barTitle.setText(R.string.app_name); main();
        }
    }

    // ---------------- 最初の画面 ----------------

    /** 状態の表示に使う組（アイコン・色・題名・説明） */
    private static final class Hero {
        int icon; int tone; String title; String sub;
        Hero(int icon, int tone, String title, String sub) { this.icon = icon; this.tone = tone; this.title = title; this.sub = sub; }
    }

    private static final int TONE_OK = 0, TONE_INFO = 1, TONE_WARN = 2, TONE_ERROR = 3;

    private void main() {
        android.content.SharedPreferences p = Fota.prefs(this);
        String st = Updater.state(this);
        String enroll = p.getString("enrollStatus", "");
        JSONObject rel = Updater.pending(this);
        String err = p.getString("lastCheckError", null);
        int freeze = Updater.freezeDays(this);
        String relId = rel == null ? "" : rel.optString("id");
        boolean sec = rel != null && "security".equals(rel.optString("type"));

        Hero h;
        if ("pending".equals(enroll)) {
            h = new Hero(R.drawable.ic_state_wait, TONE_INFO, s(R.string.st_pending), s(R.string.st_pending_sub));
        } else if ("revoked".equals(enroll)) {
            h = new Hero(R.drawable.ic_state_error, TONE_ERROR, s(R.string.st_revoked), s(R.string.st_revoked_sub));
        } else if ("DOWNLOADING".equals(st)) {
            long size = rel == null ? 0 : rel.optLong("size");
            h = new Hero(R.drawable.ic_state_progress, TONE_INFO, s(R.string.st_downloading),
                    getString(R.string.st_downloading_sub, Fota.size(this, Updater.downloaded), Fota.size(this, size)));
        } else if ("VERIFYING".equals(st)) {
            h = new Hero(R.drawable.ic_state_progress, TONE_INFO, s(R.string.st_verifying), "");
        } else if ("APPLYING".equals(st)) {
            h = new Hero(R.drawable.ic_state_progress, TONE_INFO, s(R.string.st_installing),
                    getString(R.string.st_installing_sub, Math.round(Updater.enginePercent * 100)));
        } else if ("PAUSED".equals(st)) {
            h = new Hero(R.drawable.ic_state_wait, TONE_INFO, s(R.string.st_paused), s(R.string.st_paused_sub));
        } else if ("NEED_REBOOT".equals(st)) {
            long at = p.getLong("rebootAt", 0);
            h = new Hero(R.drawable.ic_state_reboot, TONE_INFO, s(R.string.st_reboot),
                    at > System.currentTimeMillis() ? getString(R.string.st_reboot_scheduled_sub, Fota.fmtTime(this, at)) : s(R.string.st_reboot_sub));
        } else if ("NOT_WRITABLE".equals(st)) {
            h = new Hero(R.drawable.ic_state_error, TONE_ERROR, s(R.string.st_not_writable), s(R.string.st_not_writable_sub));
        } else if ("NO_SPACE".equals(st)) {
            h = new Hero(R.drawable.ic_state_warn, TONE_WARN, s(R.string.st_no_space), getString(R.string.st_no_space_sub, Fota.size(this, p.getLong("spaceNeeded", 0))));
        } else if ("REJECTED".equals(st)) {
            h = new Hero(R.drawable.ic_state_error, TONE_ERROR, s(R.string.st_rejected), s(R.string.st_rejected_sub));
        } else if ("ROLLED_BACK".equals(st)) {
            h = new Hero(R.drawable.ic_state_warn, TONE_WARN, s(R.string.st_rolled_back), s(R.string.st_rolled_back_sub));
        } else if ("FAILED".equals(st)) {
            h = new Hero(R.drawable.ic_state_warn, TONE_WARN, s(R.string.st_failed),
                    s(Updater.gaveUp(this, relId) ? R.string.st_failed_gave_up_sub : R.string.st_failed_sub));
        } else if (rel != null && "WAIT_POLICY".equals(st) && Fota.policyBlock(this) != null) {
            String[] b = Fota.policyBlock(this);
            h = new Hero(R.drawable.ic_state_wait, TONE_INFO, s(R.string.st_policy), "freeze".equals(b[0])
                    ? getString(R.string.st_policy_sub, b[1].replace("--", ""))
                    : getString(R.string.st_policy_window_sub, hm(Integer.parseInt(b[1])), hm(Integer.parseInt(b[2]))));
        } else if (rel != null && "WAIT_BATTERY".equals(st)) {
            h = new Hero(R.drawable.ic_state_wait, TONE_WARN, s(R.string.st_wait_battery), getString(R.string.st_wait_battery_sub, Fota.batteryPercent(this)));
        } else if (rel != null && "WAIT_WIFI".equals(st)) {
            h = new Hero(R.drawable.ic_state_wait, TONE_INFO, s(R.string.st_wait_wifi), s(R.string.st_wait_wifi_sub));
        } else if (rel != null) {
            h = new Hero(R.drawable.ic_state_update, sec ? TONE_WARN : TONE_INFO, s(sec ? R.string.st_available_security : R.string.st_available),
                    s(Fota.autoUpdate(this) ? R.string.st_available_sub_auto : R.string.st_available_sub_manual));
        } else if (Updater.checking && p.getLong("lastCheckOk", 0) == 0) {
            h = new Hero(R.drawable.ic_state_progress, TONE_INFO, s(R.string.st_checking), "");
        } else if ("NO_NETWORK".equals(err) || (err != null && !Fota.online(this))) {
            h = new Hero(R.drawable.ic_state_warn, TONE_WARN, s(R.string.st_no_network), s(R.string.st_no_network_sub));
        } else if ("CLOCK".equals(err)) {
            h = new Hero(R.drawable.ic_state_error, TONE_ERROR, s(R.string.st_clock), s(R.string.st_clock_sub));
        } else if (err != null && err.startsWith("CONFIG ")) {
            h = new Hero(R.drawable.ic_state_error, TONE_ERROR, s(R.string.st_config), s(R.string.st_config_sub));
        } else if (err != null) {
            h = new Hero(R.drawable.ic_state_warn, TONE_WARN, s(R.string.st_offline), s(R.string.st_offline_sub));
        } else if (freeze > 0) {
            h = new Hero(R.drawable.ic_state_warn, TONE_WARN, getString(R.string.st_freeze, freeze), s(R.string.st_freeze_sub));
        } else {
            long last = p.getLong("lastCheckOk", 0);
            h = new Hero(R.drawable.ic_state_ok, TONE_OK, s(last > 0 ? R.string.st_uptodate : R.string.st_checking),
                    Updater.checking ? s(R.string.st_checking) : getString(R.string.st_last_checked, Fota.ago(this, last)));
        }
        hero(h);
        // U1（実機の点検で発見）: 「インストールできませんでした」などを出している間に、更新の確認自体が失敗し続けていても
        // 画面からは分からなかった（履歴にしか出ない）。題名が確認の失敗でないときは、その下に一行で知らせる
        boolean checkHero = h.title.equals(s(R.string.st_no_network)) || h.title.equals(s(R.string.st_clock))
                || h.title.equals(s(R.string.st_config)) || h.title.equals(s(R.string.st_offline));
        if (err != null && !checkHero && !Updater.busy(st)) {
            long okAt = p.getLong("lastCheckOk", 0);
            String when = okAt > 0 ? getString(R.string.st_check_notice_last, Fota.ago(this, okAt)) : s(R.string.st_check_notice_never);
            LinearLayout note = card();
            note.setOrientation(LinearLayout.HORIZONTAL);
            note.setGravity(Gravity.CENTER_VERTICAL);
            note.addView(badge(s(R.string.diag_warn), TONE_WARN));
            TextView nt = text(s(R.string.st_check_notice) + "\n" + when + "  ·  " + plainReason(err), 14, R.color.on_surface);
            nt.setPadding(dp(12), 0, 0, 0);
            note.addView(nt, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            note.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            body.addView(note);
        }

        // 進み具合
        if (Updater.busy(st)) {
            ProgressBar pb = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
            pb.setProgressTintList(ColorStateList.valueOf(color(R.color.accent)));
            pb.setProgressBackgroundTintList(ColorStateList.valueOf(color(R.color.line)));
            long size = rel == null ? 1 : Math.max(1, rel.optLong("size"));
            if ("VERIFYING".equals(st)) pb.setIndeterminate(true);
            else pb.setProgress("DOWNLOADING".equals(st) ? (int) (Updater.downloaded * 100 / size) : Math.round(Updater.enginePercent * 100));
            pb.setContentDescription(h.title);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(8));
            lp.setMargins(0, dp(16), 0, dp(8));
            body.addView(pb, lp);
            livePb = pb;
        }

        // 端末 ID（承認待ち・取り消し）
        if ("pending".equals(enroll) || "revoked".equals(enroll)) {
            LinearLayout card = card();
            card.addView(label(s(R.string.lbl_device_id)));
            TextView id = new TextView(this);
            id.setText(deviceId());
            id.setTextIsSelectable(true);
            id.setTypeface(Typeface.MONOSPACE);
            id.setTextSize(18);
            id.setTextColor(color(R.color.on_surface));
            id.setPadding(0, dp(4), 0, dp(8));
            card.addView(id);
            card.addView(outlined(s(R.string.btn_copy_id), v -> {
                getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("device id", deviceId()));
                toast(s(R.string.copied));
            }));
            body.addView(card);
        }

        // リリースの内容
        boolean showRelease = rel != null && !"pending".equals(enroll) && !"revoked".equals(enroll)
                && !"IDLE".equals(st);
        if (showRelease) releaseCard(rel, st);

        // 操作
        actions(st, enroll, rel);

        // 端末の情報
        // D5: 端末の情報は 1 行ずつの表にする（ビルド番号は「端末とセキュリティの情報」へ）
        LinearLayout facts = card();
        facts.addView(lineRow(s(R.string.lbl_android), Build.VERSION.RELEASE));
        facts.addView(divider());
        facts.addView(lineRow(s(R.string.lbl_patch), Build.VERSION.SECURITY_PATCH));
        LinearLayout.LayoutParams flp = (LinearLayout.LayoutParams) facts.getLayoutParams();
        flp.topMargin = dp(16);
        facts.setPadding(dp(16), dp(2), dp(16), dp(2));
        body.addView(facts);
    }

    private void hero(Hero h) {
        // D1: アイコンと題名を横に並べ、縦の余白を詰める（最初の画面に操作ボタンまで収める）
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(4), dp(8), dp(4), dp(4));
        LinearLayout head = new LinearLayout(this);
        head.setGravity(Gravity.CENTER_VERTICAL);
        int[] tone = tone(h.tone);
        FrameLayout circle = new FrameLayout(this);
        GradientDrawable bg = new GradientDrawable();
        bg.setShape(GradientDrawable.OVAL);
        bg.setColor(tone[1]);
        circle.setBackground(bg);
        ImageView icon = new ImageView(this);
        icon.setImageResource(h.icon);
        icon.setImageTintList(ColorStateList.valueOf(tone[0]));
        icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        circle.addView(icon, new FrameLayout.LayoutParams(dp(28), dp(28), Gravity.CENTER));
        head.addView(circle, new LinearLayout.LayoutParams(dp(52), dp(52)));
        TextView t = new TextView(this);
        t.setText(h.title);
        t.setTextSize(22);
        t.setTextColor(color(R.color.on_surface));
        t.setTypeface(Typeface.create("sans-serif", Typeface.NORMAL));
        t.setPadding(dp(14), 0, 0, 0);
        t.setAccessibilityHeading(true);
        t.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        head.addView(t, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        box.addView(head);
        if (!TextUtils.isEmpty(h.sub)) {
            TextView sub = text(h.sub, 15, R.color.muted);
            sub.setPadding(0, dp(10), 0, 0);
            sub.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            box.addView(sub);
            liveSub = sub;
        }
        body.addView(box);
    }

    private void releaseCard(JSONObject rel, String st) {
        boolean sec = "security".equals(rel.optString("type"));
        LinearLayout card = card();
        LinearLayout head = new LinearLayout(this);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.addView(badge(s(sec ? R.string.rel_badge_security : R.string.rel_badge_feature), sec ? TONE_WARN : TONE_INFO));
        TextView title = text(Fota.localized(rel, "title"), 18, R.color.on_surface);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        title.setPadding(dp(10), 0, 0, 0);
        head.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        card.addView(head);
        String notes = Fota.localized(rel, "notes");
        if (!notes.isEmpty()) {
            TextView wn = text(s(R.string.rel_whats_new), 13, R.color.muted);
            wn.setPadding(0, dp(10), 0, 0);
            card.addView(wn);
            TextView n = text(notes, 14, R.color.on_surface);
            n.setPadding(0, dp(8), 0, dp(2));
            card.addView(n);
        }
        long size = rel.optLong("size");
        int minutes = (int) Math.max(5, Math.min(40, size / (100L << 20) * 2 + 5)); // 目安: 100 MB あたり 2 分＋5 分
        // D3: 大きさ・時間と「詳しく」を 1 行にまとめる
        LinearLayout metaRow = new LinearLayout(this);
        metaRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView meta = text(getString(R.string.rel_size, Fota.size(this, size)) + "  ·  " + getString(R.string.rel_time, minutes), 13, R.color.muted);
        metaRow.addView(meta, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        // 詳しく（CVE・深刻度・ID・エラーのコード）
        Button toggle = text_button(s(detailsOpen ? R.string.btn_details_hide : R.string.btn_details_show), v -> {
            detailsOpen = !detailsOpen;
            render();
        });
        toggle.setGravity(Gravity.END | Gravity.CENTER_VERTICAL);
        metaRow.addView(toggle);
        card.addView(metaRow);
        if (detailsOpen) {
            card.addView(kvRow(s(R.string.rel_id).replace(": %1$s", "").replace("：%1$s", ""), rel.optString("id")));
            String sev = rel.optString("severity", "");
            if (!sev.isEmpty() && !"null".equals(sev)) card.addView(kvRow(s(R.string.rel_severity).replace(": %1$s", "").replace("：%1$s", ""), severity(sev)));
            JSONArray cves = rel.optJSONArray("cves");
            if (cves != null && cves.length() > 0) {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < cves.length(); i++) sb.append(i > 0 ? "\n" : "").append(cves.optString(i));
                card.addView(kvRow(s(R.string.rel_cves).replace(": %1$s", "").replace("：%1$s", ""), sb.toString()));
            }
            String err = Fota.prefs(this).getString("lastError", null);
            if (err != null && ("FAILED".equals(st) || "REJECTED".equals(st) || "ROLLED_BACK".equals(st))) {
                card.addView(kvRow(s(R.string.err_code).replace(": %1$s", "").replace("：%1$s", ""), err));
            }
        }
        body.addView(card);
    }

    private void actions(String st, String enroll, JSONObject rel) {
        LinearLayout outer = new LinearLayout(this);
        outer.setOrientation(LinearLayout.VERTICAL);
        outer.setPadding(0, dp(8), 0, 0);
        LinearLayout box = outer;
        if ("pending".equals(enroll) || "revoked".equals(enroll)) {
            box.addView(filled(s(R.string.btn_check), v -> Updater.checkAsync(this, false), Updater.checking));
        } else if ("PAUSED".equals(st)) {
            box.addView(filled(s(R.string.btn_resume), v -> new Thread(() -> Updater.resume(getApplicationContext())).start(), false));
            box.addView(outlined(s(R.string.btn_cancel_update), v -> confirm(R.string.dlg_cancel_title, s(R.string.dlg_cancel_msg), R.string.act_stop,
                    () -> new Thread(() -> Updater.userCancel(getApplicationContext())).start())));
        } else if (Updater.busy(st)) {
            if (!"VERIFYING".equals(st)) box.addView(outlined(s(R.string.btn_pause), v -> new Thread(() -> Updater.pause(getApplicationContext())).start()));
            box.addView(outlined(s(R.string.btn_cancel_update), v -> confirm(R.string.dlg_cancel_title, s(R.string.dlg_cancel_msg), R.string.act_stop,
                    () -> new Thread(() -> Updater.userCancel(getApplicationContext())).start())));
        } else if ("NEED_REBOOT".equals(st)) {
            box.addView(filled(s(R.string.btn_reboot_now), v -> confirm(R.string.dlg_reboot_title, s(R.string.dlg_reboot_msg), R.string.act_restart,
                    () -> new Thread(() -> Updater.reboot(getApplicationContext(), "app")).start()), false));
            if (Fota.prefs(this).getLong("rebootAt", 0) > System.currentTimeMillis()) {
                box.addView(outlined(s(R.string.btn_reboot_unschedule), v -> Updater.unscheduleReboot(getApplicationContext())));
            } else {
                String tonight = Fota.fmtClock(this, Updater.nextNightly(this));
                box.addView(outlined(getString(R.string.btn_reboot_tonight, tonight), v -> {
                    long at = Updater.scheduleReboot(getApplicationContext());
                    toast(getString(R.string.t_reboot_scheduled, Fota.fmtTime(this, at)));
                }));
            }
        } else if (rel != null && !"REJECTED".equals(st) && !"NOT_WRITABLE".equals(st)) {
            // 自動の再試行をやめた後でも、手動ではやり直せる（TA-01）
            boolean wifiWait = "WAIT_WIFI".equals(st);
            // D4: 「あとで」と「インストール」を横に並べる（主操作は右、親指に近い側）
            LinearLayout pair = new LinearLayout(this);
            box.addView(pair);
            box = pair;
            Button laterSlot = null;
            box.addView(filled(s(wifiWait ? R.string.btn_install_mobile : ("FAILED".equals(st) || "ROLLED_BACK".equals(st) ? R.string.btn_retry : R.string.btn_install)),
                    v -> startInstall(rel), false));
            int left = Updater.postponeRemaining(this);
            if (!Updater.postponedNow(this) || left > 0) {
                Button later = outlined(left > 0 ? getString(R.string.btn_later, left) : s(R.string.btn_later_none), v -> {
                    if (Updater.postpone(getApplicationContext())) toast(getString(R.string.t_postponed, (int) Updater.postponeHours(this)));
                    else toast(s(R.string.t_cannot_postpone));
                });
                later.setEnabled(left > 0);
                laterSlot = later;
            }
            Button primary = (Button) box.getChildAt(0);
            box.removeAllViews();
            if (laterSlot != null && fitsHalf(primary) && fitsHalf(laterSlot)) {
                box.addView(laterSlot, weighted(0, dp(8)));
                box.addView(primary, weighted(dp(8), 0));
            } else if (laterSlot != null) {
                // ラベルが半分の幅に 1 行で入らないとき（長い文言・大きな文字）は縦に積む。主操作が上
                ((LinearLayout) box).setOrientation(LinearLayout.VERTICAL);
                box.addView(primary);
                box.addView(laterSlot);
            } else {
                box.addView(primary, weighted(0, 0));
            }
        } else {
            box.addView(filled(s(R.string.btn_check), v -> {
                Updater.checkAsync(this, false);
                toast(s(R.string.t_checking));
            }, Updater.checking));
        }
        body.addView(outer);
    }

    /** 横に 2 つ並べたとき、ボタンの文字が 1 行に収まるか（画面の幅・左右の余白・ボタンの内側の余白から計算） */
    private boolean fitsHalf(Button b) {
        int screen = getResources().getDisplayMetrics().widthPixels;
        int half = (screen - dp(16) * 2 - dp(8)) / 2 - b.getPaddingLeft() - b.getPaddingRight() - dp(4);
        return b.getPaint().measureText(b.getText().toString()) <= half;
    }

    private LinearLayout.LayoutParams weighted(int left, int right) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(left / 2, dp(10), right / 2, 0);
        return lp;
    }

    /** インストールの開始。電池が足りなければ止める。従量制の回線なら大きさを示して確かめる（UT-C06, C07） */
    private void startInstall(JSONObject rel) {
        if (!Fota.batteryOk(this)) {
            toast(getString(R.string.t_battery_low, Fota.batteryPercent(this)));
            return;
        }
        if (!Fota.unmetered(this) && !Fota.allowMobile(this)) {
            confirm(R.string.dlg_mobile_title, getString(R.string.dlg_mobile_msg, Fota.size(this, rel.optLong("size"))), R.string.act_download, () -> {
                toast(s(R.string.t_starting));
                Updater.installAsync(getApplicationContext(), true);
            });
            return;
        }
        toast(s(R.string.t_starting));
        Updater.installAsync(getApplicationContext(), false);
    }

    private String hm(int minutes) {
        java.util.Calendar cal = java.util.Calendar.getInstance();
        cal.set(java.util.Calendar.HOUR_OF_DAY, minutes / 60);
        cal.set(java.util.Calendar.MINUTE, minutes % 60);
        return Fota.fmtClock(this, cal.getTimeInMillis());
    }

    private String severity(String sev) {
        switch (sev.toLowerCase(java.util.Locale.ROOT)) {
            case "critical": return s(R.string.sev_critical);
            case "high": return s(R.string.sev_high);
            case "medium": return s(R.string.sev_medium);
            case "low": return s(R.string.sev_low);
            default: return sev;
        }
    }

    // ---------------- 設定 ----------------

    private void settings() {
        LinearLayout card = card();
        card.addView(switchRow(s(R.string.set_auto), s(R.string.set_auto_sum), Fota.autoUpdate(this), (sw, on) -> {
            if (!on) {
                // 止める前に影響を説明する（UT-C10）
                new AlertDialog.Builder(this).setTitle(R.string.dlg_auto_off_title).setMessage(R.string.dlg_auto_off_msg)
                        .setPositiveButton(R.string.act_turn_off, (d, w) -> {
                            Fota.prefs(this).edit().putBoolean("autoUpdate", false).apply();
                            Fota.history(this, "h_auto_off", null);
                        })
                        .setNegativeButton(R.string.act_keep, (d, w) -> sw.setChecked(true))
                        .setOnCancelListener(d -> sw.setChecked(true)).show();
            } else {
                Fota.prefs(this).edit().putBoolean("autoUpdate", true).apply();
                Fota.history(this, "h_auto_on", null);
            }
        }));
        card.addView(divider());
        card.addView(switchRow(s(R.string.set_mobile), s(R.string.set_mobile_sum), Fota.allowMobile(this), (sw, on) -> {
            Fota.prefs(this).edit().putBoolean("allowMobile", on).apply();
            Fota.history(this, on ? "h_mobile_on" : "h_mobile_off", null);
        }));
        body.addView(card);

        LinearLayout card2 = card();
        card2.addView(actionRow(s(R.string.set_reset), s(R.string.set_reset_sum), false, v ->
                confirm(R.string.set_reset, s(R.string.dlg_reset_msg), R.string.act_reset, () -> {
                    Fota.resetSettings(this);
                    Fota.history(this, "h_settings_reset", null);
                    toast(s(R.string.t_reset_done));
                    render();
                })));
        card2.addView(divider());
        card2.addView(actionRow(s(R.string.set_wipe), s(R.string.set_wipe_sum), true, v ->
                confirm(R.string.set_wipe, s(R.string.dlg_wipe_msg), R.string.act_erase, () -> {
                    Updater.wipe(getApplicationContext());
                    toast(s(R.string.t_wiped));
                    go(MAIN);
                })));
        LinearLayout.LayoutParams lp = (LinearLayout.LayoutParams) card2.getLayoutParams();
        lp.topMargin = dp(16);
        body.addView(card2);
    }

    // ---------------- 履歴 ----------------

    private void history() {
        JSONArray a = Fota.history(this);
        if (a.length() == 0) {
            TextView t = text(s(R.string.hist_empty), 16, R.color.muted);
            t.setPadding(dp(4), dp(24), dp(4), dp(24));
            body.addView(t);
            return;
        }
        LinearLayout card = card();
        boolean first = true;
        for (int i = a.length() - 1; i >= 0; i--) {
            JSONObject o = a.optJSONObject(i);
            if (o == null) continue;
            String ev = o.optString("event");
            String detail = o.optString("detail", "");
            // U2: 同じ出来事が続いたら 1 行にまとめる（確認の失敗が並んで、ほかの記録が埋もれていた）
            int same = 1;
            long oldest = o.optLong("at");
            while (i - same >= 0) {
                JSONObject n = a.optJSONObject(i - same);
                if (n == null || !ev.equals(n.optString("event")) || !detail.equals(n.optString("detail", ""))) break;
                oldest = n.optLong("at");
                same++;
            }
            i -= same - 1;
            int id = ev.startsWith("h_") ? getResources().getIdentifier(ev, "string", getPackageName()) : 0;
            if (!first) card.addView(divider());
            first = false;
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setPadding(0, dp(10), 0, dp(10));
            TextView t = text((id != 0 ? s(id) : ev) + (same > 1 ? getString(R.string.hist_times, same) : ""), 16, R.color.on_surface);
            row.addView(t);
            String time = Fota.fmtTime(this, o.optLong("at")) + (same > 1 ? " – " + Fota.fmtTime(this, oldest) : "");
            TextView m = text(time + (detail.isEmpty() ? "" : "  ·  " + plainReason(detail)), 13, R.color.muted);
            row.addView(m);
            card.addView(row);
        }
        body.addView(card);
        Button clear = text_button(s(R.string.hist_clear), v -> confirm(R.string.hist_clear, s(R.string.dlg_hist_clear), R.string.act_clear, () -> {
            Fota.clearHistory(this);
            render();
        }));
        body.addView(clear);
    }

    // ---------------- 情報（Annex II） ----------------

    private void info() {
        JSONObject p = Fota.product(this);
        LinearLayout card = card();
        card.addView(kvRow(s(R.string.info_product), s(R.string.app_name) + " " + p.optString("version")));
        card.addView(kvRow(s(R.string.info_manufacturer), Fota.localized(p, "manufacturer")));
        card.addView(kvRow(s(R.string.info_address), Fota.localized(p, "postalAddress")));
        card.addView(kvRow(s(R.string.info_contact), Fota.localized(p, "contact")));
        card.addView(kvRow(s(R.string.info_website), Fota.localized(p, "website")));
        card.addView(kvRow(s(R.string.info_security_contact), Fota.localized(p, "securityContact")));
        card.addView(kvRow(s(R.string.info_support_end), Fota.localized(p, "supportEnd") + "\n" + s(R.string.info_support_end_note)));
        card.addView(kvRow(s(R.string.info_model), Build.MANUFACTURER + " " + Build.MODEL + " (" + Build.DEVICE + ")"));
        card.addView(kvRow(s(R.string.lbl_build), Build.DISPLAY));
        card.addView(kvRow(s(R.string.info_doc), Fota.localized(p, "declarationUrl")));
        card.addView(kvRow(s(R.string.lbl_device_id), deviceId()));
        card.addView(kvRow(s(R.string.info_key), DeviceKey.exists() ? DeviceKey.securityLevel() : "-"));
        card.addView(kvRow(s(R.string.info_server), serverText()));
        body.addView(card);
        int[][] sections = {
                {R.string.info_intended_use, R.string.info_intended_use_text},
                {R.string.info_start, R.string.info_start_text},
                {R.string.info_install, R.string.info_install_text},
                {R.string.info_auto_off, R.string.info_auto_off_text},
                {R.string.info_risks, R.string.info_risks_text},
                {R.string.info_changes, R.string.info_changes_text},
                {R.string.info_safe_use, R.string.info_safe_use_text},
                {R.string.info_cvd, R.string.info_cvd_text},
                {R.string.info_data, R.string.info_data_text},
                {R.string.info_privacy, R.string.info_privacy_text},
                {R.string.info_policy, R.string.info_policy_text},
                {R.string.info_sbom, R.string.info_sbom_text},
        };
        for (int[] sec : sections) {
            TextView h = text(s(sec[0]), 18, R.color.on_surface);
            h.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            h.setAccessibilityHeading(true);
            h.setPadding(dp(4), dp(24), dp(4), dp(6));
            body.addView(h);
            TextView t = text(s(sec[1]), 15, R.color.on_surface);
            t.setPadding(dp(4), 0, dp(4), 0);
            t.setLineSpacing(0, 1.2f);
            body.addView(t);
        }
    }

    // ---------------- 自己診断 ----------------

    private void diagnostics(JSONObject result) {
        TextView intro = text(s(R.string.diag_intro), 15, R.color.muted);
        intro.setPadding(dp(4), dp(8), dp(4), dp(12));
        body.addView(intro);
        boolean[] running = {false};
        Button run = filled(s(R.string.diag_run), null, false);
        run.setOnClickListener(v -> {
            if (running[0]) return;
            running[0] = true;
            run.setText(R.string.diag_running);
            run.setEnabled(false);
            new Thread(() -> {
                JSONObject r = SelfTest.run(getApplicationContext());
                try { new Api(this).post("/api/v1/selftest", r); r.put("sent", true); } catch (Exception e) {
                    try { r.put("sent", false); } catch (Exception ignored) { }
                }
                runOnUiThread(() -> { if ("diagnostics".equals(page)) { body.removeAllViews(); diagnostics(r); } });
            }).start();
        });
        body.addView(run);
        if (result == null) return;
        JSONArray items = result.optJSONArray("items");
        int pass = 0, fail = 0, warn = 0;
        for (int i = 0; items != null && i < items.length(); i++) {
            String stt = items.optJSONObject(i).optString("status");
            if ("PASS".equals(stt)) pass++; else if ("FAIL".equals(stt)) fail++; else if ("WARN".equals(stt)) warn++;
        }
        TextView sum = text(getString(R.string.diag_summary, pass, fail, warn) + "\n"
                + s(result.optBoolean("sent") ? R.string.diag_sent : R.string.diag_not_sent), 15, R.color.on_surface);
        sum.setPadding(dp(4), dp(16), dp(4), dp(8));
        sum.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        body.addView(sum);
        LinearLayout card = card();
        // U3: 不合格 → 警告 → 情報 → 合格 の順に並べる（直すべき項目が 22 項目の途中に散らばっていた）
        java.util.List<JSONObject> sorted = new java.util.ArrayList<>();
        for (int i = 0; items != null && i < items.length(); i++) sorted.add(items.optJSONObject(i));
        java.util.Collections.sort(sorted, (x, y) -> rank(x.optString("status")) - rank(y.optString("status")));
        for (int i = 0; i < sorted.size(); i++) {
            JSONObject it = sorted.get(i);
            String stt = it.optString("status");
            LinearLayout row = new LinearLayout(this);
            row.setPadding(0, dp(10), 0, dp(10));
            int tone = "PASS".equals(stt) ? TONE_OK : "FAIL".equals(stt) ? TONE_ERROR : "WARN".equals(stt) ? TONE_WARN : TONE_INFO;
            int label = "PASS".equals(stt) ? R.string.diag_pass : "FAIL".equals(stt) ? R.string.diag_fail : "WARN".equals(stt) ? R.string.diag_warn : R.string.diag_info;
            TextView b = badge(s(label), tone);
            row.addView(b, new LinearLayout.LayoutParams(dp(84), ViewGroup.LayoutParams.WRAP_CONTENT));
            LinearLayout col = new LinearLayout(this);
            col.setOrientation(LinearLayout.VERTICAL);
            col.setPadding(dp(12), 0, 0, 0);
            col.addView(text(it.optString("title"), 15, R.color.on_surface));
            String d = it.optString("detail");
            col.addView(text(it.optString("req") + (d.isEmpty() ? "" : "  ·  " + d), 12, R.color.muted));
            row.addView(col, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            card.addView(row);
            if (i < sorted.size() - 1) card.addView(divider());
        }
        LinearLayout.LayoutParams lp = (LinearLayout.LayoutParams) card.getLayoutParams();
        lp.topMargin = dp(8);
        body.addView(card);
    }

    private static int rank(String st) {
        return "FAIL".equals(st) ? 0 : "WARN".equals(st) ? 1 : "INFO".equals(st) ? 2 : 3;
    }

    /** 記録の原因（例外名・エラーコード）を、利用者に分かる言葉に言い換える。元の名前は括弧で残す（問い合わせ用） */
    private String plainReason(String d) {
        String[][] map = {
                {"SSLHandshakeException", "r_tls"}, {"CertPathValidatorException", "r_tls"}, {"ConnectException", "r_connect"},
                {"SocketTimeoutException", "r_timeout"}, {"UnknownHostException", "r_host"}, {"NO_NETWORK", "r_network"},
                {"CLOCK", "r_clock"}, {"CONFIG ", "r_config"}, {"sha256_mismatch", "r_sha"}, {"size_out_of_range", "r_size"},
                {"device_mismatch", "r_device"}, {"downgrade", "r_downgrade"}, {"DOWNLOAD_INVALID_METADATA", "r_format"},
                {"HTTP 403", "r_forbidden"}, {"HTTP 5", "r_server"},
        };
        for (String[] m : map) {
            int k = d.indexOf(m[0]);
            if (k < 0) continue;
            int id = getResources().getIdentifier(m[1], "string", getPackageName());
            if (id == 0) break;
            return d.substring(0, k) + s(id) + "（" + d.substring(k) + "）";
        }
        return d;
    }

    // ---------------- 部品 ----------------

    private String s(int id) { return getString(id); }

    private int color(int id) { return getColor(id); }

    private int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }

    private String deviceId() {
        try { return DeviceKey.exists() ? DeviceKey.deviceId() : s(R.string.info_not_created); } catch (Exception e) { return "-"; }
    }

    /** [前景, 背景] */
    private int[] tone(int t) {
        switch (t) {
            case TONE_OK: return new int[]{color(R.color.ok), color(R.color.ok_soft)};
            case TONE_WARN: return new int[]{color(R.color.warn), color(R.color.warn_soft)};
            case TONE_ERROR: return new int[]{color(R.color.error), color(R.color.error_soft)};
            default: return new int[]{color(R.color.accent), color(R.color.accent_soft)};
        }
    }

    private TextView text(String s, int sp, int colorRes) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color(colorRes));
        return t;
    }

    private TextView label(String s) {
        TextView t = text(s, 13, R.color.muted);
        t.setPadding(0, 0, 0, dp(2));
        return t;
    }

    private TextView badge(String s, int toneId) {
        int[] tn = tone(toneId);
        TextView b = text(s, 12, R.color.on_surface);
        b.setTextColor(tn[0]);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setGravity(Gravity.CENTER);
        b.setPadding(dp(10), dp(3), dp(10), dp(3));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(12));
        bg.setColor(tn[1]);
        b.setBackground(bg);
        return b;
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(16), dp(12), dp(16), dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(16));
        bg.setColor(color(R.color.surface));
        bg.setStroke(dp(1), color(R.color.line));
        c.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(10);
        c.setLayoutParams(lp);
        return c;
    }

    private View divider() {
        View v = new View(this);
        v.setBackgroundColor(color(R.color.line));
        v.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(1) / 2 + 1)));
        return v;
    }

    private View lineRow(String k, String v) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(10), 0, dp(10));
        row.addView(text(k, 14, R.color.muted), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(text(v, 14, R.color.on_surface));
        row.setContentDescription(k + ": " + v);
        return row;
    }

    private View kvRow(String k, String v) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setPadding(0, dp(8), 0, dp(8));
        row.addView(label(k));
        TextView t = text(TextUtils.isEmpty(v) ? "-" : v, 15, R.color.on_surface);
        t.setTextIsSelectable(true);
        row.addView(t);
        row.setContentDescription(k + ": " + v);
        return row;
    }

    private Button styled(String label, View.OnClickListener l, boolean primary) {
        Button b = new Button(this, null, 0, android.R.style.Widget_DeviceDefault_Button_Borderless);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(16);
        b.setMinHeight(dp(52)); // 手袋でも押せる 48dp 以上を保つ
        b.setPadding(dp(16), dp(10), dp(16), dp(10));
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(28));
        if (primary) {
            bg.setColor(color(R.color.accent));
            b.setTextColor(new ColorStateList(new int[][]{{-android.R.attr.state_enabled}, {}},
                    new int[]{color(R.color.muted), color(R.color.on_accent)}));
        } else {
            bg.setColor(color(R.color.surface));
            bg.setStroke(dp(1), color(R.color.line));
            b.setTextColor(new ColorStateList(new int[][]{{-android.R.attr.state_enabled}, {}},
                    new int[]{color(R.color.muted), color(R.color.accent)}));
        }
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(color(R.color.accent_soft)), bg, null));
        if (l != null) b.setOnClickListener(l);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(10);
        b.setLayoutParams(lp);
        return b;
    }

    private Button filled(String label, View.OnClickListener l, boolean disabled) {
        Button b = styled(label, l, true);
        if (disabled) {
            b.setEnabled(false);
            ((GradientDrawable) ((RippleDrawable) b.getBackground()).getDrawable(0)).setColor(color(R.color.line));
        }
        return b;
    }

    private Button outlined(String label, View.OnClickListener l) {
        return styled(label, l, false);
    }

    private Button text_button(String label, View.OnClickListener l) {
        Button b = new Button(this, null, 0, android.R.style.Widget_DeviceDefault_Button_Borderless);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(15);
        b.setTextColor(color(R.color.accent));
        b.setMinHeight(dp(48));
        b.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        b.setPadding(0, 0, 0, 0);
        b.setOnClickListener(l);
        return b;
    }

    private ImageButton iconButton(int icon, int desc) {
        ImageButton b = new ImageButton(this, null, 0, android.R.style.Widget_DeviceDefault_ImageButton);
        b.setImageResource(icon);
        b.setImageTintList(ColorStateList.valueOf(color(R.color.on_surface)));
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(color(R.color.accent_soft)), null, new GradientDrawable() {{ setShape(OVAL); setColor(0xFF000000); }}));
        b.setContentDescription(s(desc));
        b.setLayoutParams(new LinearLayout.LayoutParams(dp(48), dp(48)));
        return b;
    }

    interface OnToggle { void toggle(Switch sw, boolean on); }

    private View switchRow(String title, String summary, boolean on, OnToggle t) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(10), 0, dp(10));
        row.setMinimumHeight(dp(64));
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.addView(text(title, 16, R.color.on_surface));
        TextView sm = text(summary, 13, R.color.muted);
        sm.setPadding(0, dp(2), dp(12), 0);
        col.addView(sm);
        row.addView(col, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Switch sw = new Switch(this);
        sw.setChecked(on);
        sw.setContentDescription(title);
        sw.setOnCheckedChangeListener((v, checked) -> t.toggle(sw, checked));
        row.addView(sw);
        row.setOnClickListener(v -> sw.toggle());
        return row;
    }

    private View actionRow(String title, String summary, boolean danger, View.OnClickListener l) {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(0, dp(12), 0, dp(12));
        col.setMinimumHeight(dp(64));
        col.addView(text(title, 16, danger ? R.color.error : R.color.on_surface));
        TextView sm = text(summary, 13, R.color.muted);
        sm.setPadding(0, dp(2), 0, 0);
        col.addView(sm);
        col.setBackground(new RippleDrawable(ColorStateList.valueOf(color(R.color.accent_soft)), null, new GradientDrawable() {{ setColor(0xFF000000); }}));
        col.setClickable(true);
        col.setOnClickListener(l);
        return col;
    }

    private void confirm(int title, String msg, int positive, Runnable ok) {
        new AlertDialog.Builder(this).setTitle(title).setMessage(msg)
                .setPositiveButton(positive, (d, w) -> ok.run())
                .setNegativeButton(R.string.act_cancel, null).show();
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_SHORT).show();
    }

    /** 接続先の表示。組織の設定か、アプリに固定か。設定に誤りがあればその理由 */
    private String serverText() {
        try {
            ServerConfig sc = ServerConfig.load(this);
            return getString(sc.managed ? R.string.info_server_managed : R.string.info_server_fixed, sc.url);
        } catch (ServerConfig.Invalid e) {
            return getString(R.string.info_server_invalid, e.reason);
        } catch (Exception e) {
            return "-";
        }
    }
}
