package org.example.runtimefixture;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import java.util.Objects;
import java.util.UUID;
import org.json.JSONException;

public class EchoActivity extends Activity {
    final String eventId = UUID.randomUUID().toString();
    final long startedAt = System.currentTimeMillis();

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            if (state != null) return;
            SelfTest.record(this, "RECEIVED");
            SelfTest.record(this, "PROCESSING");
            SelfTest.record(this, matchesSample() ? "HANDLED" : "FAILED");
        } catch (JSONException failure) {
            throw new IllegalStateException(failure);
        } finally {
            finish();
        }
    }

    final boolean matchesSample() {
        String expected = this instanceof LinkActivity ? SelfTest.URI : null;
        Intent intent = getIntent();
        return Intent.ACTION_VIEW.equals(intent.getAction()) && getPackageName().equals(intent.getPackage())
            && getComponentName().equals(intent.getComponent()) && intent.getType() == null
            && intent.hasCategory(Intent.CATEGORY_DEFAULT) && intent.getCategories().size() == 1
            && intent.hasExtra("dispatch_id") && intent.getExtras().size() == 1
            && Objects.equals(expected, intent.getDataString());
    }
}
