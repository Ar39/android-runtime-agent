package org.example.runtimefixture;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.net.Uri;
import android.os.Bundle;
import android.os.Process;
import android.widget.Button;
import android.widget.LinearLayout;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

public final class SelfTest extends Activity {
    static final String URI = "fixture://local.invalid/echo";
    private static volatile SelfTest foreground;
    private static String activeId;
    private static JSONArray events = new JSONArray();

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        for (boolean link : new boolean[]{false, true}) {
            Button sample = new Button(this);
            sample.setText(link ? "Link sample" : "Explicit sample");
            sample.setOnClickListener(view -> startActivity(sample(link)));
            layout.addView(sample);
        }
        setContentView(layout);
    }

    @Override protected void onResume() { super.onResume(); foreground = this; }
    @Override protected void onPause() { foreground = null; super.onPause(); }

    private Intent sample(boolean link) {
        Intent intent = new Intent(this, link ? LinkActivity.class : EchoActivity.class)
            .setPackage(getPackageName()).setAction(Intent.ACTION_VIEW).addCategory(Intent.CATEGORY_DEFAULT);
        return link ? intent.setData(Uri.parse(URI)) : intent;
    }

    public static synchronized void runOnce(String id, boolean link) throws Exception {
        SelfTest owner = foreground;
        if (owner == null || !id.matches("DSP_[a-f0-9]{32}") || id.equals(activeId)) {
            throw new IllegalStateException("Fixture unavailable or duplicate dispatch");
        }
        Intent intent = owner.sample(link);
        ActivityInfo info = owner.getPackageManager().getActivityInfo(intent.getComponent(), 0);
        if (info.exported || info.permission != null || !owner.getPackageName().equals(info.processName)
                || info.applicationInfo.uid != Process.myUid() || !info.enabled) {
            throw new IllegalStateException("Invalid fixture declaration");
        }
        activeId = id;
        events = new JSONArray();
        owner.startActivity(intent.putExtra("dispatch_id", id));
    }

    static synchronized void record(Activity receiver, String stage) throws JSONException {
        Intent intent = receiver.getIntent();
        String id = intent.getStringExtra("dispatch_id");
        if (id == null || !id.equals(activeId) || events.length() >= 3 || intent.getType() != null
                || !receiver.getComponentName().equals(intent.getComponent())
                || !intent.hasCategory(Intent.CATEGORY_DEFAULT) || intent.getCategories().size() != 1) return;
        events.put(new JSONObject().put("stage", stage).put("dispatch_id", id)
            .put("package_name", intent.getPackage()).put("component", receiver.getClass().getName())
            .put("action", intent.getAction()).put("category", Intent.CATEGORY_DEFAULT)
            .put("pid", Process.myPid()).put("data_uri", JSONObject.wrap(intent.getDataString())));
    }

    public static synchronized String drain(String id) {
        if (!id.equals(activeId)) throw new IllegalStateException("Fixture correlation lost");
        String batch = events.toString();
        events = new JSONArray();
        return batch;
    }
}
