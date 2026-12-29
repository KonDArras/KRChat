package chat.karachat.app;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** First launch, or the "Change server" shortcut: asks for the server. After that it opens the chat straight away. */
public class ServerActivity extends Activity {
    private static final String CHANGE = "chat.karachat.app.CHANGE_SERVER";
    private static final String KEY = "domain";

    /** Checked again when read, so only a real domain is ever opened. */
    static String saved(Context c) {
        return ServerAddress.domain(c.getSharedPreferences("server", MODE_PRIVATE).getString(KEY, null));
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String domain = saved(this);
        if (domain != null && !CHANGE.equals(getIntent().getAction())) {
            open();
            return;
        }

        int pad = Math.round(24 * getResources().getDisplayMetrics().density);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_VERTICAL);
        box.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText(R.string.server_title);
        title.setTextSize(26);
        TextView help = new TextView(this);
        help.setText(R.string.server_help);
        help.setTextSize(16);
        help.setPadding(0, pad / 2, 0, pad / 2);

        EditText field = new EditText(this);
        field.setHint(R.string.server_hint);
        field.setContentDescription(getString(R.string.server_title));
        field.setSingleLine(true);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        field.setImeOptions(EditorInfo.IME_ACTION_GO);
        if (domain != null) field.setText(domain);

        Button go = new Button(this);
        go.setText(R.string.server_open);
        go.setOnClickListener(v -> save(field));
        field.setOnEditorActionListener((v, action, event) -> {
            save(field);
            return true;
        });

        box.addView(title);
        box.addView(help);
        box.addView(field);
        box.addView(go);
        ScrollView page = new ScrollView(this);
        page.setFillViewport(true);
        page.setFitsSystemWindows(true);
        page.addView(box);
        setContentView(page);
    }

    private void save(EditText field) {
        String domain = ServerAddress.domain(field.getText().toString());
        if (domain == null) {
            field.setError(getString(R.string.server_bad));
            return;
        }
        getSharedPreferences("server", MODE_PRIVATE).edit().putString(KEY, domain).commit();
        open();
    }

    private void open() {
        startActivity(new Intent(this, ChatActivity.class));
        finish();
    }
}
