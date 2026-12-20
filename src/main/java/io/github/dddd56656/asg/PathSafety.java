package io.github.dddd56656.asg;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure path normalization, Zip Slip detection, and skill identifier/namespace validation.
 */
public final class PathSafety {

    private static final Pattern DRIVE_PREFIX = Pattern.compile("^[A-Za-z]:");
    private static final Pattern SLUG_PATTERN = Pattern.compile("^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$");
    private static final Pattern NAMESPACE_PATTERN = Pattern.compile("^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$");

    private static final Set<String> RESERVED_DEVICE_NAMES = Set.of(
            "con", "prn", "aux", "nul",
            "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
            "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9"
    );

    private static final Set<String> RESERVED_SKILL_NAMES = Set.of(
            "system", "root", "admin", "self", "default", "global",
            "claude", "codex", "antigravity", "__proto__", "constructor", "prototype"
    );

    private PathSafety() {
    }

    public record EntryValidation(boolean safe, String normalizedPath, String canonicalKey, String reason) {
    }

    /**
     * Validates an archive or lockfile relative path against traversal, absolute paths,
     * Windows drive/UNC prefixes, null bytes, and backslash path separators.
     */
    public static EntryValidation validateRelativeEntryPath(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return new EntryValidation(false, "", "", "Empty entry path");
        }
        if (rawPath.indexOf('\0') >= 0) {
            return new EntryValidation(false, rawPath, rawPath, "Entry path contains NUL byte");
        }
        boolean hasBackslash = rawPath.indexOf('\\') >= 0;
        String slashNormalized = rawPath.replace('\\', '/');

        if (rawPath.startsWith("\\\\") || slashNormalized.startsWith("//")) {
            return new EntryValidation(false, slashNormalized, slashNormalized.toLowerCase(Locale.ROOT),
                    "UNC or double-slash absolute path is forbidden");
        }
        if (DRIVE_PREFIX.matcher(slashNormalized).find()) {
            return new EntryValidation(false, slashNormalized, slashNormalized.toLowerCase(Locale.ROOT),
                    "Windows drive-letter path is forbidden");
        }
        if (slashNormalized.startsWith("/")) {
            return new EntryValidation(false, slashNormalized, slashNormalized.toLowerCase(Locale.ROOT),
                    "Leading root slash makes entry path absolute");
        }

        String[] rawSegments = slashNormalized.split("/", -1);
        Deque<String> stack = new ArrayDeque<>();
        boolean sawParentRef = false;
        for (String seg : rawSegments) {
            if (seg.isEmpty() || ".".equals(seg)) {
                continue;
            }
            if ("..".equals(seg)) {
                sawParentRef = true;
                if (!stack.isEmpty()) {
                    stack.removeLast();
                } else {
                    stack.addLast("..");
                }
                continue;
            }
            if (DRIVE_PREFIX.matcher(seg).find()) {
                return new EntryValidation(false, slashNormalized, slashNormalized.toLowerCase(Locale.ROOT),
                        "Embedded Windows drive token in entry segment: " + seg);
            }
            stack.addLast(seg);
        }

        String normalized = String.join("/", stack);
        if (rawPath.endsWith("/") && !normalized.isEmpty()) {
            normalized = normalized + "/";
        }
        String canonicalKey = normalized.endsWith("/") && normalized.length() > 1
                ? normalized.substring(0, normalized.length() - 1).toLowerCase(Locale.ROOT)
                : normalized.toLowerCase(Locale.ROOT);

        if (sawParentRef) {
            return new EntryValidation(false, normalized, canonicalKey,
                    "Entry path contains parent-directory traversal token '..'");
        }
        if (hasBackslash) {
            return new EntryValidation(false, normalized, canonicalKey,
                    "Entry path uses backslash separator instead of POSIX '/'");
        }
        if (normalized.isEmpty()) {
            return new EntryValidation(false, rawPath, rawPath.toLowerCase(Locale.ROOT),
                    "Entry path collapses to empty relative path");
        }
        return new EntryValidation(true, normalized, canonicalKey, null);
    }

    /**
     * Validates a skill identifier/slug (`name`, `id`, or `slug`).
     * Returns an error reason if invalid or reserved; empty Optional when valid.
     */
    public static Optional<String> validateIdentifier(String fieldName, String value) {
        if (value == null || value.isBlank()) {
            return Optional.of("Field '" + fieldName + "' is blank");
        }
        if (value.indexOf('\0') >= 0) {
            return Optional.of("Field '" + fieldName + "' contains NUL byte");
        }
        if (value.contains("..") || value.contains("/") || value.contains("\\")) {
            return Optional.of("Field '" + fieldName + "' contains path/traversal tokens: " + value);
        }
        if (DRIVE_PREFIX.matcher(value).find() || value.startsWith("//") || value.startsWith("\\\\")) {
            return Optional.of("Field '" + fieldName + "' resembles a drive or UNC path: " + value);
        }
        if (value.length() > 64) {
            return Optional.of("Field '" + fieldName + "' exceeds 64 characters (" + value.length() + ")");
        }
        if (!SLUG_PATTERN.matcher(value).matches()) {
            return Optional.of("Field '" + fieldName + "' does not match lowercase slug pattern [a-z0-9][a-z0-9._-]*[a-z0-9]: " + value);
        }
        String lower = value.toLowerCase(Locale.ROOT);
        int dotIdx = lower.indexOf('.');
        String stem = dotIdx >= 0 ? lower.substring(0, dotIdx) : lower;
        if (RESERVED_DEVICE_NAMES.contains(stem)) {
            return Optional.of("Field '" + fieldName + "' conflicts with Windows reserved device name: " + value);
        }
        if (RESERVED_SKILL_NAMES.contains(lower)) {
            return Optional.of("Field '" + fieldName + "' conflicts with reserved identifier: " + value);
        }
        return Optional.empty();
    }

    /**
     * Validates an optional skill namespace field.
     */
    public static Optional<String> validateNamespace(String value) {
        if (value == null || value.isBlank()) {
            return Optional.of("Field 'namespace' is blank");
        }
        if (value.contains("..") || value.contains("/") || value.contains("\\") || DRIVE_PREFIX.matcher(value).find()) {
            return Optional.of("Field 'namespace' contains path/traversal tokens: " + value);
        }
        if (!NAMESPACE_PATTERN.matcher(value).matches()) {
            return Optional.of("Field 'namespace' must match [a-z0-9][a-z0-9-]{0,38}[a-z0-9]: " + value);
        }
        if (RESERVED_SKILL_NAMES.contains(value.toLowerCase(Locale.ROOT))
                || RESERVED_DEVICE_NAMES.contains(value.toLowerCase(Locale.ROOT))) {
            return Optional.of("Field 'namespace' conflicts with reserved name: " + value);
        }
        return Optional.empty();
    }

    /**
     * Converts a relative normalized path to lowercase forward-slash canonical form
     * for duplicate detection and policy matching.
     */
    public static String normalizeForMatch(String path) {
        if (path == null) {
            return "";
        }
        String s = path.replace('\\', '/').trim();
        while (s.startsWith("./")) {
            s = s.substring(2);
        }
        while (s.startsWith("/")) {
            s = s.substring(1);
        }
        return s;
    }

    /**
     * Supports simple glob matching (`*` within segment, `**` across segments, `?` single char).
     */
    public static boolean globMatches(String pattern, String path) {
        String normPattern = normalizeForMatch(pattern);
        String normPath = normalizeForMatch(path);
        StringBuilder regex = new StringBuilder("^");
        int i = 0;
        while (i < normPattern.length()) {
            char c = normPattern.charAt(i);
            if (c == '*') {
                if (i + 1 < normPattern.length() && normPattern.charAt(i + 1) == '*') {
                    regex.append(".*");
                    i += 2;
                } else {
                    regex.append("[^/]*");
                    i++;
                }
            } else if (c == '?') {
                regex.append("[^/]");
                i++;
            } else if ("\\.^$+{}[]()|".indexOf(c) >= 0) {
                regex.append('\\').append(c);
                i++;
            } else {
                regex.append(c);
                i++;
            }
        }
        regex.append('$');
        return Pattern.compile(regex.toString()).matcher(normPath).matches();
    }
}
