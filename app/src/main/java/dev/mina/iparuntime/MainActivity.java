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
import android.view.View;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Local IPA inspection app. It does not execute iOS binaries. */
public class MainActivity extends Activity {
    private static final int PICK_IPA = 41;
    private static final int SAVE_REPORT = 42;
    private static final long MAX_IPA_BYTES = 2L * 1024L * 1024L * 1024L;
    private static final long MAX_POINTER_WALK_IMAGE = 64L * 1024L * 1024L;
    private static final int MAX_ARCHIVE_ENTRIES = 100000;

    private TextView status;
    private TextView output;
    private Button saveButton;
    private String currentReport = "";

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        buildUi();
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(24, 28, 24, 20);
        root.setBackgroundColor(0xFF10131B);

        TextView title = new TextView(this);
        title.setText("IPA Runtime Lab");
        title.setTextColor(0xFFFFFFFF);
        title.setTextSize(25);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("تحلیل محلی بسته‌های iOS");
        subtitle.setTextColor(0xFFB8C3D9);
        subtitle.setTextSize(14);
        subtitle.setPadding(0, 6, 0, 14);
        root.addView(subtitle);

        TextView notice = new TextView(this);
        notice.setText("این نسخه فایل IPA را بررسی می‌کند؛ هنوز برنامه‌های iOS را اجرا نمی‌کند.");
        notice.setTextColor(0xFFFFD18A);
        notice.setTextSize(13);
        notice.setBackgroundColor(0xFF282319);
        notice.setPadding(12, 12, 12, 12);
        root.addView(notice);

        Button pick = new Button(this);
        pick.setText("انتخاب فایل IPA");
        pick.setOnClickListener(v -> chooseIpa());
        root.addView(pick);

        status = new TextView(this);
        status.setText("آمادهٔ انتخاب فایل");
        status.setTextColor(0xFF9FB2D0);
        status.setTextSize(13);
        status.setPadding(0, 12, 0, 8);
        root.addView(status);

        ScrollView scroll = new ScrollView(this);
        output = new TextView(this);
        output.setTextColor(0xFFE7ECF5);
        output.setTextSize(13);
        output.setTextIsSelectable(true);
        output.setText("فایل IPA را انتخاب کن. گزارش شامل اطلاعات برنامه، Bundle ID، نسخهٔ iOS، معماری Mach-O و برخی وابستگی‌ها خواهد بود.");
        output.setPadding(0, 12, 0, 16);
        scroll.addView(output);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));

        saveButton = new Button(this);
        saveButton.setText("ذخیرهٔ گزارش");
        saveButton.setEnabled(false);
        saveButton.setOnClickListener(v -> saveReport());
        root.addView(saveButton);

        TextView footer = new TextView(this);
        footer.setText("تحلیل روی دستگاه انجام می‌شود؛ فایل IPA آپلود یا اجرا نمی‌شود.");
        footer.setTextColor(0xFF71809A);
        footer.setTextSize(11);
        footer.setPadding(0, 8, 0, 0);
        root.addView(footer);

        setContentView(root);
    }

    private void chooseIpa() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.setType("*/*");
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.putExtra(Intent.EXTRA_MIME_TYPES, new String[] {"application/zip", "application/octet-stream"});
        startActivityForResult(i, PICK_IPA);
    }

    private void saveReport() {
        if (currentReport.isEmpty()) return;
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("text/plain");
        i.putExtra(Intent.EXTRA_TITLE, "ipa-analysis.txt");
        startActivityForResult(i, SAVE_REPORT);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        if (requestCode == PICK_IPA) {
            currentReport = "";
            saveButton.setEnabled(false);
            status.setText("در حال کپی و تحلیل فایل...");
            output.setText("لطفاً صبر کن؛ فایل در همین دستگاه بررسی می‌شود.");
            new Thread(() -> {
                String report;
                try { report = inspect(uri); }
                catch (Exception e) { report = "تحلیل ناموفق بود: " + safeMessage(e); }
                final String result = report;
                runOnUiThread(() -> {
                    currentReport = result;
                    output.setText(result);
                    status.setText(result.startsWith("گزارش تحلیل IPA") ? "تحلیل تمام شد" : "تحلیل با خطا تمام شد");
                    saveButton.setEnabled(!result.isEmpty());
                });
            }).start();
        } else if (requestCode == SAVE_REPORT) {
            status.setText("در حال ذخیرهٔ گزارش...");
            new Thread(() -> {
                String result;
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    if (out == null) throw new IllegalStateException("امکان نوشتن در مقصد وجود ندارد");
                    out.write(currentReport.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    result = "گزارش ذخیره شد";
                } catch (Exception e) {
                    result = "ذخیرهٔ گزارش ناموفق بود: " + safeMessage(e);
                }
                final String message = result;
                runOnUiThread(() -> status.setText(message));
            }).start();
        }
    }

    private String inspect(Uri uri) throws Exception {
        File temp = File.createTempFile("ipa-runtime-", ".zip", getCacheDir());
        try {
            try (InputStream in = getContentResolver().openInputStream(uri);
                 FileOutputStream out = new FileOutputStream(temp)) {
                if (in == null) throw new IllegalArgumentException("فایل قابل خواندن نیست");
                byte[] buffer = new byte[32 * 1024];
                int n;
                long total = 0;
                while ((n = in.read(buffer)) != -1) {
                    total += n;
                    if (total > MAX_IPA_BYTES) throw new IllegalArgumentException("حجم IPA از سقف ۲ گیگابایت این نسخه بیشتر است");
                    out.write(buffer, 0, n);
                }
                if (total < 22) throw new IllegalArgumentException("فایل انتخاب‌شده خالی یا ناقص است");
            }
            return inspectArchive(temp);
        } finally {
            // Always remove the temporary copy, including when parsing fails.
            //noinspection ResultOfMethodCallIgnored
            temp.delete();
        }
    }

    private String inspectArchive(File ipa) throws Exception {
        StringBuilder report = new StringBuilder("گزارش تحلیل IPA\n====================\n");
        report.append("حجم فایل: ").append(ipa.length() / 1024).append(" KB\n");
        List<String> entries = new ArrayList<>();
        List<String> binaries = new ArrayList<>();
        String appRoot = null;
        int fileCount = 0;
        boolean didPointerWalk = false;

        try (ZipFile zip = new ZipFile(ipa)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                if (++fileCount > MAX_ARCHIVE_ENTRIES)
                    throw new IllegalArgumentException("تعداد فایل‌های داخل IPA بیش از حد مجاز است");
                String name = e.getName();
                if (name.startsWith("Payload/") && name.endsWith(".app/Info.plist")) {
                    String candidateRoot = name.substring(0, name.length() - "Info.plist".length());
                    if (appRoot == null || candidateRoot.length() < appRoot.length()) appRoot = candidateRoot;
                }
                if (entries.size() < 30) entries.add(name);

                if (name.startsWith("Payload/") && binaries.size() < 50) {
                    try (InputStream bin = zip.getInputStream(e)) {
                        byte[] head = new byte[256 * 1024];
                        int got = readPrefix(bin, head);
                        if (got > 0) {
                            byte[] exact = new byte[got];
                            System.arraycopy(head, 0, exact, 0, got);
                            String info = MachOInspector.describe(exact);
                            if (info != null) {
                                String loadPlan = MachOLoadPlan.inspect(exact, e.getSize());
                                String fixups = inspectChainedFixups(zip, e, exact);
                                String pointerWalk = "";
                                if (!didPointerWalk) {
                                    pointerWalk = inspectPointerChains(zip, e);
                                    didPointerWalk = true;
                                }
                                binaries.add(name + "\n    " + info + loadPlan + fixups + pointerWalk);
                            }
                        }
                    } catch (Exception ex) {
                        binaries.add(name + "\n    خطا در بررسی فایل اجرایی: " + safeMessage(ex));
                    }
                }
            }

            report.append("تعداد فایل‌ها: ").append(fileCount).append("\n");
            if (appRoot == null) {
                report.append("\nساختار استاندارد Payload/*.app/Info.plist پیدا نشد.\n");
            } else {
                report.append("مسیر اپ: ").append(appRoot).append("\n");
                ZipEntry plist = zip.getEntry(appRoot + "Info.plist");
                if (plist != null) {
                    try (InputStream p = zip.getInputStream(plist)) {
                        byte[] plistBytes = readAllBounded(p, 32 * 1024 * 1024);
                        boolean binary = plistBytes.length >= 8 && plistBytes[0] == 'b'
                                && plistBytes[1] == 'p' && plistBytes[2] == 'l'
                                && plistBytes[3] == 'i' && plistBytes[4] == 's' && plistBytes[5] == 't';
                        Map<String, Object> meta = binary
                                ? BinaryPlistReader.read(plistBytes)
                                : PlistReader.readXml(new java.io.ByteArrayInputStream(plistBytes));
                        report.append("\nInfo.plist: ").append(binary ? "Binary plist" : "XML plist").append("\n");
                        appendField(report, meta, "CFBundleDisplayName", "نام نمایشی");
                        appendField(report, meta, "CFBundleName", "نام برنامه");
                        appendField(report, meta, "CFBundleIdentifier", "Bundle ID");
                        appendField(report, meta, "CFBundleShortVersionString", "نسخه");
                        appendField(report, meta, "CFBundleVersion", "Build");
                        appendField(report, meta, "MinimumOSVersion", "حداقل iOS");
                        appendField(report, meta, "CFBundleExecutable", "فایل اجرایی");
                        appendField(report, meta, "UIDeviceFamily", "خانواده دستگاه");
                        appendField(report, meta, "UIRequiredDeviceCapabilities", "قابلیت‌های موردنیاز دستگاه");
                    } catch (Exception ex) {
                        report.append("خطا در تفسیر Info.plist: ").append(safeMessage(ex)).append("\n");
                    }
                }
            }
        }

        report.append("\nMach-O های شناسایی‌شده: ").append(binaries.size()).append("\n");
        if (binaries.isEmpty()) report.append("سربرگ Mach-O در ورودی‌های بررسی‌شده پیدا نشد.\n");
        for (String binary : binaries) report.append(" • ").append(binary).append("\n");

        report.append("\nنمونه فایل‌های بسته:\n");
        for (String entry : entries) report.append(" • ").append(entry).append("\n");
        report.append("\nنتیجه: تحلیل محلی ZIP، Info.plist، Mach-O و متادیتای chained-fixups انجام شد.\n");
        report.append("محدودیت: این برنامه هنوز IPA را اجرا نمی‌کند. pointerها فقط تحلیل می‌شوند و هیچ rebase/bind اعمال نمی‌شود؛ dyld linker، Objective-C Runtime، Foundation و UIKit هنوز پیاده‌سازی نشده‌اند.");
        return report.toString();
    }

    private static String inspectPointerChains(ZipFile zip, ZipEntry entry) {
        long size = entry.getSize();
        if (size <= 0 || size > MAX_POINTER_WALK_IMAGE)
            return "\\nPointer-chain walk skipped (executable exceeds 64 MiB or size is unknown).";
        try (InputStream in = zip.getInputStream(entry)) {
            byte[] image = readAllBounded(in, (int)MAX_POINTER_WALK_IMAGE);
            return "\\n" + DyldChainedFixupWalker.inspect(image);
        } catch (Exception ex) {
            return "\\nPointer-chain walk unavailable: " + safeMessage(ex);
        }
    }

    private static String inspectChainedFixups(ZipFile zip, ZipEntry entry, byte[] prefix) {
        long[] range = MachOInspector.findChainedFixupsRange(prefix);
        if (range == null) return "\\nChained fixups: no visible ARM64 LC_DYLD_CHAINED_FIXUPS command";
        long offset = range[0], size = range[1], entrySize = entry.getSize();
        if (offset < 0 || size < 28 || size > 16L * 1024L * 1024L)
            return "\\nChained fixups: skipped (invalid or over 16 MiB)";
        if (entrySize >= 0 && (offset > entrySize || size > entrySize - offset))
            return "\\nChained fixups: rejected (data range exceeds executable)";
        try (InputStream in = zip.getInputStream(entry)) {
            skipFully(in, offset);
            byte[] blob = readExactly(in, (int)size);
            return "\\n" + DyldChainedFixupsReader.inspect(blob);
        } catch (Exception ex) {
            return "\\nChained fixups: could not read data (" + safeMessage(ex) + ")";
        }
    }

    private static int readPrefix(InputStream in, byte[] buffer) throws Exception {
        int offset = 0;
        while (offset < buffer.length) {
            int n = in.read(buffer, offset, buffer.length - offset);
            if (n < 0) break;
            if (n > 0) offset += n;
        }
        return offset;
    }

    private static void skipFully(InputStream in, long count) throws Exception {
        while (count > 0) {
            long skipped = in.skip(count);
            if (skipped > 0) count -= skipped;
            else {
                if (in.read() < 0) throw new java.io.EOFException("unexpected end while seeking fixups");
                count--;
            }
        }
    }

    private static byte[] readExactly(InputStream in, int size) throws Exception {
        byte[] data = new byte[size];
        int offset = 0;
        while (offset < size) {
            int n = in.read(data, offset, size - offset);
            if (n < 0) throw new java.io.EOFException("truncated fixups blob");
            if (n > 0) offset += n;
        }
        return data;
    }

    private static byte[] readAllBounded(InputStream in, int maxBytes) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int n;
        while ((n = in.read(buffer)) != -1) {
            if ((long)out.size() + n > maxBytes) throw new IllegalArgumentException("داده از سقف مجاز بیشتر است");
            out.write(buffer, 0, n);
        }
        return out.toByteArray();
    }

    private static void appendField(StringBuilder out, Map<String, Object> map, String key, String label) {
        Object value = map.get(key);
        if (value != null) out.append(label).append(": ").append(value).append("\n");
    }

    private static String safeMessage(Exception e) {
        String message = e.getMessage();
        return message == null || message.trim().isEmpty() ? e.getClass().getSimpleName() : message;
    }
}
