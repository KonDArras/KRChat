package chat.karachat.app;

import android.net.Uri;
import com.google.androidbrowserhelper.trusted.LauncherActivity;

/**
 * Opens the saved server in the phone's browser as a Trusted Web Activity. It is full screen when that server lists this
 * app's key in /.well-known/assetlinks.json; otherwise the browser shows its address bar.
 */
public class ChatActivity extends LauncherActivity {
    @Override
    protected Uri getLaunchingUrl() {
        // ServerActivity only starts this with a saved, valid domain.
        return Uri.parse("https://" + ServerActivity.saved(this) + "/");
    }
}
