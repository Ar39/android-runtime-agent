package org.example.runtimefixture;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.os.Bundle;
import android.os.Process;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.UUID;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

public final class SelfTest extends Activity {
    static final String URI = "fixture://local.invalid/echo";
    private static volatile SelfTest foreground;
    private static String activeId;
    private static String resolved;
    private static boolean explicitHandled;
    private static long dispatchedAt;
    private static String receipt = "";
    private TextView result;
    private static JSONArray events = new JSONArray();

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        result = new TextView(this);
        layout.addView(result);
        for (boolean link : new boolean[]{false, true}) {
            Button sample = new Button(this);
            sample.setText(link ? "Link sample (observation)" : "Explicit sample (observation)");
            sample.setOnClickListener(view -> startActivity(sample(link).setClass(this,
                link ? LinkActivity.class : EchoActivity.class)));
            layout.addView(sample);
        }
        setContentView(layout);
    }

    @Override protected void onResume() {
        super.onResume();
        foreground = this;
        result.setText(receipt);
    }
    @Override protected void onPause() { foreground = null; super.onPause(); }

    private Intent sample(boolean link) {
        Intent intent = new Intent(Intent.ACTION_VIEW).setPackage(getPackageName()).addCategory(Intent.CATEGORY_DEFAULT);
        return link ? intent.setData(Uri.parse(URI)) : intent.setClass(this, EchoActivity.class);
    }

    private static boolean privateTarget(ActivityInfo info, Class<?> expected) {
        return info != null && !info.exported && info.permission == null && info.enabled
            && info.targetActivity == null && expected.getName().equals(info.name)
            && "org.example.runtimefixture".equals(info.packageName) && info.packageName.equals(info.processName)
            && info.applicationInfo.uid == Process.myUid();
    }

    public static synchronized void runOnceV3(String id, boolean link) throws Exception {
        SelfTest owner = foreground;
        if (owner == null || !id.matches("DSP_[a-f0-9]{32}") || id.equals(activeId) || (link && !explicitHandled)) {
            throw new IllegalStateException("Fixture unavailable or duplicate dispatch");
        }
        Intent intent = owner.sample(link);
        PackageManager manager = owner.getPackageManager();
        resolved = null;
        if (link) {
            List<ResolveInfo> choices = manager.queryIntentActivities(intent, PackageManager.MATCH_DEFAULT_ONLY);
            ResolveInfo selected = manager.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY);
            if (intent.getComponent() != null || !owner.getPackageName().equals(intent.getPackage())
                    || choices.size() != 1 || !privateTarget(choices.get(0).activityInfo, LinkActivity.class)
                    || selected == null || !privateTarget(selected.activityInfo, LinkActivity.class)) {
                throw new IllegalStateException("Blocked: no unique private resolver target");
            }
            resolved = selected.activityInfo.name;
        } else if (!privateTarget(manager.getActivityInfo(intent.getComponent(), 0), EchoActivity.class)) {
            throw new IllegalStateException("Invalid fixture declaration");
        }
        explicitHandled = false;
        receipt = "";
        activeId = id;
        events = new JSONArray();
        dispatchedAt = System.currentTimeMillis();
        owner.startActivity(intent.putExtra("dispatch_id", id));
    }

    static synchronized void record(EchoActivity receiver, String stage) throws JSONException {
        Intent intent = receiver.getIntent();
        String id = intent.getStringExtra("dispatch_id");
        if (id == null || !id.equals(activeId) || events.length() >= 3) return;
        boolean valid = receiver.matchesSample();
        String data = valid ? intent.getDataString() : "unexpected";
        JSONObject event = new JSONObject().put("stage", stage).put("dispatch_id", id)
            .put("fixture_event_id", receiver.eventId).put("activity_started_at", receiver.startedAt)
            .put("dispatch_time_ms", dispatchedAt).put("event_time_ms", System.currentTimeMillis())
            .put("resolved_component", resolved == null ? JSONObject.NULL : resolved).put("component_specified", resolved == null)
            .put("process_name", receiver.getApplicationInfo().processName)
            .put("mime_type", intent.getType() == null ? JSONObject.NULL : "unexpected")
            .put("extras_summary", valid ? "dispatch_id:String" : "unexpected")
            .put("package_name", intent.getPackage()).put("component", receiver.getClass().getName())
            .put("action", valid ? intent.getAction() : "unexpected")
            .put("category", valid ? intent.getCategories().iterator().next() : "unexpected")
            .put("pid", Process.myPid()).put("data_uri", data == null ? JSONObject.NULL : data);
        if (valid && "HANDLED".equals(stage)) {
            String code = UUID.randomUUID().toString().replace("-", "").substring(0, 12);
            String challenge = id + ":" + receiver.eventId + ":" + code;
            try {
                byte[] hash = MessageDigest.getInstance("SHA-256").digest(challenge.getBytes(StandardCharsets.UTF_8));
                StringBuilder digest = new StringBuilder();
                for (byte value : hash) digest.append(String.format("%02x", value & 255));
                event.put("receipt_hash", digest.toString());
            } catch (NoSuchAlgorithmException failure) {
                throw new IllegalStateException(failure);
            }
            receipt = receiver.getClass().getSimpleName() + " HANDLED: " + code;
            explicitHandled = resolved == null;
        } else if (!valid) {
            receipt = "Unexpected input: FAILED";
        }
        events.put(event);
    }

    public static synchronized String drain(String id) {
        if (!id.equals(activeId)) throw new IllegalStateException("Fixture correlation lost");
        String batch = events.toString();
        events = new JSONArray();
        return batch;
    }
}
