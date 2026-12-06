package dev.mina.iparuntime;

import org.xmlpull.v1.XmlPullParser;
import android.util.Xml;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

/** Small, defensive reader for XML-format Apple property lists. */
final class PlistReader {
    private PlistReader() {}

    static Map<String, Object> readXml(InputStream input) throws Exception {
        XmlPullParser p = Xml.newPullParser();
        p.setInput(input, "UTF-8");
        int event;
        do { event = p.next(); } while (event != XmlPullParser.START_TAG && event != XmlPullParser.END_DOCUMENT);
        if (event != XmlPullParser.START_TAG || !"plist".equals(p.getName()))
            throw new IllegalArgumentException("Not an XML property list");
        while ((event = p.next()) != XmlPullParser.START_TAG && event != XmlPullParser.END_DOCUMENT) {}
        if (event != XmlPullParser.START_TAG || !"dict".equals(p.getName()))
            throw new IllegalArgumentException("Root property-list value is not a dictionary");
        Object root = parseValue(p);
        if (!(root instanceof Map)) throw new IllegalArgumentException("Invalid plist root");
        //noinspection unchecked
        return (Map<String, Object>) root;
    }

    private static Object parseValue(XmlPullParser p) throws Exception {
        String tag = p.getName();
        if ("dict".equals(tag)) {
            Map<String, Object> map = new LinkedHashMap<>();
            while (true) {
                int e = nextTag(p);
                if (e == XmlPullParser.END_TAG && "dict".equals(p.getName())) break;
                if (e != XmlPullParser.START_TAG || !"key".equals(p.getName()))
                    throw new IllegalArgumentException("Malformed plist dictionary");
                String key = p.nextText();
                e = nextTag(p);
                if (e != XmlPullParser.START_TAG) throw new IllegalArgumentException("Missing value for " + key);
                map.put(key, parseValue(p));
            }
            return map;
        }
        if ("array".equals(tag)) {
            ArrayList<Object> list = new ArrayList<>();
            while (true) {
                int e = nextTag(p);
                if (e == XmlPullParser.END_TAG && "array".equals(p.getName())) break;
                if (e != XmlPullParser.START_TAG) throw new IllegalArgumentException("Malformed plist array");
                list.add(parseValue(p));
            }
            return list;
        }
        if ("true".equals(tag) || "false".equals(tag)) {
            skipElement(p);
            return Boolean.valueOf("true".equals(tag));
        }
        if ("string".equals(tag) || "key".equals(tag)) return p.nextText();
        if ("integer".equals(tag)) {
            String value = p.nextText().trim();
            try { return Long.valueOf(value); } catch (NumberFormatException ex) { return value; }
        }
        if ("real".equals(tag)) {
            String value = p.nextText().trim();
            try { return Double.valueOf(value); } catch (NumberFormatException ex) { return value; }
        }
        if ("date".equals(tag) || "data".equals(tag)) return p.nextText();
        throw new IllegalArgumentException("Unsupported plist value: " + tag);
    }

    private static int nextTag(XmlPullParser p) throws Exception {
        int e;
        do { e = p.next(); } while (e != XmlPullParser.START_TAG && e != XmlPullParser.END_TAG && e != XmlPullParser.END_DOCUMENT);
        return e;
    }

    private static void skipElement(XmlPullParser p) throws Exception {
        int depth = 1;
        while (depth > 0) {
            int e = p.next();
            if (e == XmlPullParser.START_TAG) depth++;
            else if (e == XmlPullParser.END_TAG) depth--;
            else if (e == XmlPullParser.END_DOCUMENT) break;
        }
    }
}
