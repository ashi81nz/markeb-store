package com.markeb.store;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Forced-update release-notes handling (v67): extract the section
 * written in the user's language from bilingual (fa/en) release
 * notes and render Markdown cleanly as plain text — headings and
 * bullets kept, raw ** / ## / link syntax never shown. Pure Java,
 * no Android dependencies, so it is unit-tested on the JVM.
 */
public final class ReleaseNotes {
    private ReleaseNotes() { }

    public static boolean isRtl(String lang) {
        return "fa".equals(lang) || "ar".equals(lang) || "ur".equals(lang);
    }

    /** Native display name for each of the app's 12 languages. */
    public static String languageName(String code) {
        if (code == null) return "English";
        switch (code) {
            case "fa": return "فارسی";
            case "zh": return "中文";
            case "ru": return "Русский";
            case "es": return "Español";
            case "pt": return "Português";
            case "de": return "Deutsch";
            case "fr": return "Français";
            case "ja": return "日本語";
            case "ko": return "한국어";
            case "hi": return "हिन्दी";
            case "ar": return "العربية";
            default: return "English";
        }
    }

    private static int persianScore(String s) {
        int score = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ("پچگژ".indexOf(c) >= 0) score += 3;
            else if (c >= '\u0600' && c <= '\u06FF') score += 1;
        }
        return score;
    }

    private static int latinScore(String s) {
        int score = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) score++;
        }
        return score;
    }

    /** Classify a chunk: "fa", "en", or "" when unclear/mixed. */
    static String classify(String chunk) {
        String lower = chunk.toLowerCase(Locale.US);
        boolean faHead = lower.contains("فارسی") || lower.contains("persian")
                || lower.contains("dir=\"rtl\"") || lower.contains("dir='rtl'")
                || lower.contains("dir=rtl");
        boolean enHead = lower.contains("english") || lower.contains("انگلیسی");
        int fa = persianScore(chunk);
        int en = latinScore(chunk);
        if (faHead && fa > 20) return "fa";
        if (enHead && en > 20 && fa < en / 4) return "en";
        if (fa > 10 && fa * 2 > en) return "fa";
        if (en > 10 && fa * 4 < en) return "en";
        return "";
    }

    /**
     * Extract the fa or en section from bilingual release notes.
     * Sections are split on top-level headings, horizontal rules and
     * rtl/ltr div markers; each chunk is classified by script and
     * heading keywords. Returns the section text, or null when no
     * section in that language exists (caller falls back honestly).
     * Single-language notes return the whole text for that language.
     */
    public static String extractSection(String notes, String lang) {
        if (notes == null || notes.trim().isEmpty()) return null;
        if (!"fa".equals(lang) && !"en".equals(lang)) return null;
        List<String> chunks = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        for (String line : notes.split("\n", -1)) {
            String t = line.trim();
            boolean boundary = t.matches("#{1,2}\\s+.*")
                    || t.matches("(-{3,}|\\*{3,}|_{3,})")
                    || t.toLowerCase(Locale.US).contains("<div dir=");
            if (boundary && cur.toString().trim().length() > 0) {
                chunks.add(cur.toString());
                cur = new StringBuilder();
            }
            cur.append(line).append("\n");
        }
        if (cur.toString().trim().length() > 0) chunks.add(cur.toString());

        StringBuilder match = new StringBuilder();
        boolean anyClassified = false;
        for (String chunk : chunks) {
            String kind = classify(chunk);
            if (!kind.isEmpty()) anyClassified = true;
            if (lang.equals(kind)) {
                if (match.length() > 0) match.append("\n");
                match.append(chunk.trim());
            }
        }
        if (match.length() > 0) return match.toString().trim();
        // No bilingual structure: whole notes belong to one language.
        if (!anyClassified) {
            String whole = classify(notes);
            if (lang.equals(whole) || whole.isEmpty()) return notes.trim();
            return null;
        }
        return null;
    }

    /**
     * Render Markdown as clean plain text: headings become plain
     * heading lines, bullets become "• ", bold/italic/code markers
     * and link syntax are removed (link text kept), images dropped,
     * HTML tags stripped, tables flattened to "a — b" lines.
     */
    public static String renderMarkdown(String md) {
        if (md == null) return "";
        StringBuilder out = new StringBuilder();
        boolean lastBlank = true;
        for (String raw : md.split("\n", -1)) {
            String line = raw.trim();
            // Drop HTML wrappers (div dir=rtl etc.) but keep inner text.
            line = line.replaceAll("(?i)<br\\s*/?>", "");
            line = line.replaceAll("<[^>]+>", "").trim();
            if (line.matches("(-{3,}|\\*{3,}|_{3,})")) {
                if (!lastBlank) { out.append("\n"); lastBlank = true; }
                continue;
            }
            if (line.isEmpty()) {
                if (!lastBlank) { out.append("\n"); lastBlank = true; }
                continue;
            }
            boolean heading = line.matches("#{1,6}\\s+.*");
            line = line.replaceFirst("#{1,6}\\s+", "");
            boolean bullet = line.matches("([-*+]|\\d+[.)])\\s+.*");
            line = line.replaceFirst("([-*+]|\\d+[.)])\\s+", "");
            if (line.startsWith(">")) line = line.substring(1).trim();
            // Table rows: | a | b | -> a — b ; separator rows dropped.
            if (line.length() >= 2 && line.startsWith("|") && line.endsWith("|")) {
                String inner = line.substring(1, line.length() - 1).trim();
                if (inner.matches("[\\s:|-]+")) continue;
                line = inner.replaceAll("\\s*\\|\\s*", " — ");
                bullet = true;
            }
            line = line.replaceAll("!\\[[^\\]]*\\]\\([^)]*\\)", ""); // images
            line = line.replaceAll("\\[([^\\]]+)\\]\\([^)]*\\)", "$1"); // links
            line = line.replace("**", "").replace("__", "")
                    .replace("`", "").replace("~~", "");
            line = line.replaceAll("(?<!\\w)\\*([^*]+)\\*(?!\\w)", "$1");
            line = line.replaceAll("\\s+", " ").trim();
            if (line.isEmpty()) continue;
            if (heading && !lastBlank) out.append("\n");
            out.append(bullet ? "• " : "").append(line).append("\n");
            lastBlank = false;
        }
        return out.toString().trim();
    }
}
