package com.scamshield;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.style.BackgroundColorSpan;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import com.google.mlkit.vision.common.InputImage;
import com.google.mlkit.vision.text.TextRecognition;
import com.google.mlkit.vision.text.TextRecognizer;
import com.google.mlkit.vision.text.latin.TextRecognizerOptions;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public class MainActivity extends Activity {
    private static final int PICK_IMAGE = 7;
    private EventStore store;
    private EditText input;
    private LinearLayout results;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        store = new EventStore(this);
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(16), dp(48), dp(16), dp(24));

        page.addView(label("ScamShield", 28, true));
        page.addView(label("Don't just know it's a scam. Know why.", 15, false));
        input = new EditText(this);
        input.setHint("Paste a suspicious message");
        input.setMinLines(3);
        page.addView(input);
        page.addView(button("Check message", () -> check("Pasted", input.getText().toString())));
        page.addView(button("Check a screenshot", () -> startActivityForResult(
                new Intent(Intent.ACTION_GET_CONTENT).setType("image/*"), PICK_IMAGE)));
        page.addView(button("Run KYC scam demo", this::demo));
        page.addView(button("Allow notification access", () -> startActivity(
                new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))));
        page.addView(button("Clear history", () -> {
            store.clear();
            results.removeAllViews();
            Toast.makeText(this, "History cleared", Toast.LENGTH_SHORT).show();
        }));
        results = new LinearLayout(this);
        results.setOrientation(LinearLayout.VERTICAL);
        page.addView(results);

        ScrollView scroll = new ScrollView(this);
        scroll.addView(page);
        setContentView(scroll);

        if (Build.VERSION.SDK_INT >= 33) requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
        if (state == null) handle(getIntent());
    }

    @Override protected void onNewIntent(Intent intent) { super.onNewIntent(intent); handle(intent); }
    @Override protected void onDestroy() { store.close(); super.onDestroy(); }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        if (request == PICK_IMAGE && result == RESULT_OK && data != null) readImage(data.getData());
    }

    private void handle(Intent i) {
        String saved = i.getStringExtra("saved");
        if (saved != null) {
            for (AttackChain.Event e : store.all()) {
                if (e.text.equals(saved)) { input.setText(saved); show(e, AttackChain.find(e, store.all())); }
            }
        } else if (Intent.ACTION_SEND.equals(i.getAction())) {
            Uri image = i.getParcelableExtra(Intent.EXTRA_STREAM);
            String text = i.getStringExtra(Intent.EXTRA_TEXT);
            if (image != null) readImage(image);
            else if (text != null) { input.setText(text); check("Shared", text); }
        }
    }

    private void readImage(Uri uri) {
        try {
            TextRecognizer reader = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS);
            reader.process(InputImage.fromFilePath(this, uri))
                    .addOnSuccessListener(t -> {
                        String text = t.getText().replace('\n', ' ');
                        input.setText(text);
                        check("Screenshot", text);
                    })
                    .addOnFailureListener(e -> Toast.makeText(this, "Could not read the image", Toast.LENGTH_LONG).show())
                    .addOnCompleteListener(x -> reader.close());
        } catch (Exception e) {
            Toast.makeText(this, "Could not open the image", Toast.LENGTH_LONG).show();
        }
    }

    private void check(String source, String text) {
        if (text.trim().isEmpty()) return;
        AttackChain.Event e = new AttackChain.Event(System.currentTimeMillis(), source, "", text.trim());
        store.add(e);
        show(e, AttackChain.find(e, store.all()));
    }

    /** Three-stage KYC campaign from the walkthrough. Kept in memory, not saved. */
    private void demo() {
        long now = System.currentTimeMillis();
        List<AttackChain.Event> events = new ArrayList<>();
        events.add(new AttackChain.Event(now - 120000, "SMS", "", "Your KYC has expired. Verify within 24 hours: bit.ly/verify-now"));
        events.add(new AttackChain.Event(now - 60000, "WhatsApp", "", "Hello, this is customer support. Complete verification immediately to prevent account suspension."));
        AttackChain.Event last = new AttackChain.Event(now, "Link", "", "Verify your account: enter your bank password and OTP.");
        input.setText(last.text);
        show(last, AttackChain.find(last, events));
    }

    private void show(AttackChain.Event e, List<AttackChain.Event> chain) {
        ScamDetector.Result r = e.result;
        results.removeAllViews();
        int tint = r.score >= WARN() ? 0xFFFDE4E4 : r.score >= 20 ? 0xFFFFF3D6 : 0xFFE3F6E3;
        card(tint, r.level() + (r.score >= 20 ? ": " + r.topic : ""), "Risk score " + r.score + " / 100");

        if (!r.evidence.isEmpty()) {
            SpannableString marked = new SpannableString(e.text);
            String lower = e.text.toLowerCase(Locale.ROOT);
            for (String phrase : r.evidence) {
                int at = lower.indexOf(phrase.toLowerCase(Locale.ROOT));
                if (at >= 0) marked.setSpan(new BackgroundColorSpan(0xFFFFE08A), at, at + phrase.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
            card(Color.WHITE, "Evidence Map", marked);
            card(Color.WHITE, "Scam DNA", String.join("  |  ", r.dna));
            card(Color.WHITE, "Social Engineering Map", String.join("  |  ", r.tactics));
        }
        if (chain.size() > 1) {
            StringBuilder timeline = new StringBuilder();
            for (int i = 0; i < chain.size(); i++) {
                AttackChain.Event c = chain.get(i);
                timeline.append(i + 1).append(". ").append(c.source).append(": ").append(c.text).append('\n');
            }
            card(0xFFE4EEFC, "Attack Chain (" + chain.size() + " linked)", timeline.toString().trim());
        }
        if (r.score >= 20) card(0xFFFFF3D6, "Likely next step", ScamDetector.nextStep(r));
        card(0xFFE3F6E3, "What to do", "\u2022 " + String.join("\n\u2022 ", ScamDetector.actions(r)));
    }

    private static int WARN() { return ScamDetector.WARN_AT; }

    private void card(int color, String title, CharSequence body) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(14), dp(12), dp(14), dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(12));
        bg.setStroke(dp(1), 0x22000000);
        box.setBackground(bg);
        box.addView(label(title, 17, true));
        box.addView(label(body, 15, false));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(10);
        results.addView(box, lp);
    }

    private TextView label(CharSequence text, int size, boolean bold) {
        TextView v = new TextView(this);
        v.setText(text);
        v.setTextSize(size);
        v.setTextColor(0xFF1B1B1F);
        if (bold) v.setTypeface(Typeface.DEFAULT_BOLD);
        v.setPadding(0, dp(3), 0, dp(3));
        return v;
    }

    private Button button(String text, Runnable action) {
        Button b = new Button(this);
        b.setText(text);
        b.setOnClickListener(v -> action.run());
        return b;
    }

    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density); }
}
