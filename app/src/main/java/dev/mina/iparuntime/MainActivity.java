package dev.mina.iparuntime;

import android.app.Activity;
import android.os.Bundle;
import android.content.Intent;
import android.net.Uri;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.graphics.Typeface;
import java.io.InputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** IPA package inspection only. This app does not execute iOS binaries. */
public class MainActivity extends Activity {
    private static final int PICK_IPA = 41;
    private TextView output;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(28, 36, 28, 24);
        root.setBackgroundColor(0xFF10131B);

        TextView title = new TextView(this);
        title.setText("IPA Runtime Lab");
        title.setTextColor(0xFFFFFFFF);
        title.setTextSize(26);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("تحلیل ساختار IPA و معماری اجرایی iOS");
        subtitle.setTextColor(0xFFB8C3D9);
        subtitle.setTextSize(15);
        subtitle.setPadding(0, 8, 0, 24);
        root.addView(subtitle);

        Button pick = new Button(this);
        pick.setText("انتخاب فایل IPA");
        pick.setOnClickListener(v -> {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.setType("*/*");
            i.addCategory(Intent.CATEGORY_OPENABLE);
            startActivityForResult(i, PICK_IPA);
        });
        root.addView(pick);

        ScrollView scroll = new ScrollView(this);
        output = new TextView(this);
        output.setTextColor(0xFFE7ECF5);
        output.setTextSize(14);
        output.setText("یک فایل IPA انتخاب کن.\n\nاین نسخه بسته را بررسی می‌کند و معماری Mach-O را تشخیص می‌دهد؛ اجرای برنامه‌های iOS هنوز پیاده‌سازی نشده است.");
        output.setPadding(0, 24, 0, 0);
        scroll.addView(output);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(root);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != PICK_IPA || resultCode != RESULT_OK || data == null) return;
        Uri uri = data.getData();
        output.setText("در حال بررسی بسته...");
        new Thread(() -> {
            String report;
            try { report = inspect(uri); }
            catch (Exception e) { report = "خطا در خواندن IPA: " + e.getMessage(); }
            final String result = report;
            runOnUiThread(() -> output.setText(result));
        }).start();
    }

    private String inspect(Uri uri) throws Exception {
        File temp = new File(getCacheDir(), "selected.ipa");
        try (InputStream in = getContentResolver().openInputStream(uri);
             FileOutputStream out = new FileOutputStream(temp)) {
            if (in == null) throw new Exception("فایل قابل خواندن نیست");
            byte[] b = new byte[16384]; int n;
            while ((n = in.read(b)) > 0) out.write(b, 0, n);
        }

        StringBuilder report = new StringBuilder("گزارش تحلیل IPA\n====================\n");
        report.append("حجم فایل: ").append(temp.length() / 1024).append(" KB\n");
        List<String> entries = new ArrayList<>();
        List<String> binaries = new ArrayList<>();
        String appRoot = null;
        int fileCount = 0;

        try (ZipFile zip = new ZipFile(temp)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                fileCount++;
                String name = e.getName();
                if (name.startsWith("Payload/") && name.endsWith(".app/Info.plist"))
                    appRoot = name.substring(0, name.length() - "Info.plist".length());
                if (entries.size() < 25) entries.add(name);

                // Inspect only a small prefix; never load an entire embedded executable.
                if (name.startsWith("Payload/") && binaries.size() < 40) {
                    try (InputStream bin = zip.getInputStream(e)) {
                        byte[] head = new byte[4096];
                        int got = bin.read(head);
                        if (got > 0) {
                            byte[] exact = new byte[got];
                            System.arraycopy(head, 0, exact, 0, got);
                            String info = MachOInspector.describe(exact);
                            if (info != null) binaries.add(name + "\n    " + info);
                        }
                    } catch (Exception ignored) { /* Continue scanning other package entries. */ }
                }
            }
        }

        if (appRoot == null) report.append("هشدار: مسیر استاندارد Payload/*.app/Info.plist پیدا نشد.\n");
        else report.append("بستهٔ اپلیکیشن: ").append(appRoot).append("\n");
        report.append("تعداد فایل‌ها: ").append(fileCount).append("\n");

        report.append("\nفایل‌های اجرایی Mach-O شناسایی‌شده: ").append(binaries.size()).append("\n");
        if (binaries.isEmpty()) report.append("هیچ سربرگ Mach-O در ورودی‌های بررسی‌شده پیدا نشد.\n");
        for (String binary : binaries) report.append(" • ").append(binary).append("\n");

        report.append("\nنمونه فایل‌های بسته:\n");
        for (String entry : entries) report.append(" • ").append(entry).append("\n");
        report.append("\nنتیجه: ساختار ZIP و سربرگ‌های Mach-O بررسی شدند.\n");
        report.append("محدودیت فعلی: Info.plist هنوز تفسیر نمی‌شود و هیچ کد iOS اجرا نمی‌شود.\n");
        report.append("گام بعدی: parser کامل Info.plist، load commandها و وابستگی‌های framework.");
        temp.delete();
        return report.toString();
    }
}
