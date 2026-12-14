package org.example.runtimefixture;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import java.util.Objects;
import org.json.JSONException;

public class EchoActivity extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            if (state != null) return;
            SelfTest.record(this, "RECEIVED");
            if (matchesSample()) SelfTest.record(this, "HANDLED");
        } catch (JSONException failure) {
            throw new IllegalStateException(failure);
        } finally {
            finish();
        }
    }

    private boolean matchesSample() throws JSONException {
        SelfTest.record(this, "PROCESSING");
        String expected = this instanceof LinkActivity ? SelfTest.URI : null;
        return Intent.ACTION_VIEW.equals(getIntent().getAction())
            && Objects.equals(expected, getIntent().getDataString());
    }
}
