package io.github.dddd56656.asg;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.dddd56656.asg.Models.Finding;
import io.github.dddd56656.asg.Models.Location;
import io.github.dddd56656.asg.Models.LockEntry;
import io.github.dddd56656.asg.Models.Lockfile;
import io.github.dddd56656.asg.Models.Severity;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitOption;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Generates and verifies deterministic sorted SHA-256 {@code skills-lock.json} (schema v1).
 */
public final class LockfileManager {

    public static final String DEFAULT_LOCK_FILENAME = "skills-lock.json";
    public static final int SCHEMA_VERSION = 1;
    public static final String ALGORITHM = "sha256";

    private static final Pattern SHA256_HEX = Pattern.compile("^[0-9a-f]{64}$");
    private static final HexFormat HEX = HexFormat.of();

    private LockfileManager() {
    }

    public static Lockfile generate(Path bundleDir) throws IOException {
        return generate(bundleDir, DEFAULT_LOCK_FILENAME);
    }

    public static Lockfile generate(Path bundleDir, String lockFilenameToSkip) throws IOException {
        validateDirectory(bundleDir);
        Map<String, LockEntry> entries = collectDirectoryEntries(bundleDir, lockFilenameToSkip);
        List<LockEntry> sorted = new ArrayList<>(entries.values());
        sorted.sort(Comparator.comparing(LockEntry::path));
        String generatedAt = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
        return new Lockfile(SCHEMA_VERSION, ALGORITHM, generatedAt, sorted.size(), List.copyOf(sorted));
    }

    public static void writeLockfile(Lockfile lockfile, Path outFile) throws IOException {
        Path parent = outFile.toAbsolutePath().getParent();
        if (parent != null && !Files.exists(parent)) {
            Files.createDirectories(parent);
        }
        Files.writeString(outFile, StrictJson.writePretty(lockfile), StandardCharsets.UTF_8);
    }

    public static Map<String, LockEntry> collectDirectoryEntries(Path rootDir, String excludedRelativePath) throws IOException {
        validateDirectory(rootDir);
        String excluded = excludedRelativePath != null ? PathSafety.normalizeForMatch(excludedRelativePath) : null;
        Map<String, LockEntry> entries = new TreeMap<>();
        Path realRoot = rootDir.toRealPath(LinkOption.NOFOLLOW_LINKS);
        try (Stream<Path> stream = Files.walk(realRoot, Integer.MAX_VALUE, new FileVisitOption[0])) {
            List<Path> paths = stream.sorted().toList();
            for (Path p : paths) {
                if (Files.isSymbolicLink(p)) {
                    String rel = toRelativeUnix(realRoot, p);
                    throw new IOException("Refusing to follow symbolic link in bundle directory: " + rel);
                }
                if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                String rel = toRelativeUnix(realRoot, p);
                if (excluded != null && rel.equals(excluded)) {
                    continue;
                }
                long size = Files.size(p);
                String hash = sha256File(p);
                entries.put(rel, new LockEntry(rel, size, hash));
            }
        }
        return entries;
    }

    public static List<Finding> verifyDirectory(Path bundleDir, Path lockPath) throws IOException {
        validateDirectory(bundleDir);
        if (!Files.exists(lockPath) || !Files.isRegularFile(lockPath)) {
            throw new IOException("Lockfile not found or not a regular file: " + lockPath);
        }
        String lockJson = Files.readString(lockPath, StandardCharsets.UTF_8);
        String lockLabel = lockPath.getFileName() != null ? lockPath.getFileName().toString() : DEFAULT_LOCK_FILENAME;

        // Exclude lockfile only if it lives directly inside bundleDir
        String excluded = null;
        Path normBundle = bundleDir.toAbsolutePath().normalize();
        Path normLock = lockPath.toAbsolutePath().normalize();
        if (normLock.startsWith(normBundle)) {
            excluded = toRelativeUnix(normBundle, normLock);
        }

        Map<String, LockEntry> actual = collectDirectoryEntries(bundleDir, excluded);
        return verifyEntries(actual, lockJson, lockLabel);
    }

    public static List<Finding> verifyEntries(Map<String, LockEntry> actualFiles, String lockJson, String lockLabel) {
        List<Finding> findings = new ArrayList<>();
        Lockfile parsed;
        try {
            parsed = parseLockfile(lockJson);
        } catch (IllegalArgumentException | IOException e) {
            findings.add(new Finding(
                    "ASG011",
                    Severity.ERROR,
                    "Malformed lockfile: " + e.getMessage(),
                    new Location(lockLabel, 1, 1),
                    truncate(e.getMessage(), 160),
                    RuleCatalog.byId("ASG011").remediation()
            ));
            return findings;
        }

        Map<String, LockEntry> expected = new LinkedHashMap<>();
        for (LockEntry entry : parsed.files()) {
            PathSafety.EntryValidation v = PathSafety.validateRelativeEntryPath(entry.path());
            if (!v.safe()) {
                findings.add(new Finding(
                        "ASG011",
                        Severity.ERROR,
                        "Unsafe path inside lockfile: " + v.reason(),
                        new Location(lockLabel, 1, 1),
                        entry.path(),
                        RuleCatalog.byId("ASG011").remediation()
                ));
                continue;
            }
            if (expected.putIfAbsent(v.normalizedPath(), entry) != null) {
                findings.add(new Finding(
                        "ASG011",
                        Severity.ERROR,
                        "Duplicate path entry inside lockfile: " + v.normalizedPath(),
                        new Location(lockLabel, 1, 1),
                        v.normalizedPath(),
                        RuleCatalog.byId("ASG011").remediation()
                ));
            }
        }

        TreeSet<String> allPaths = new TreeSet<>();
        allPaths.addAll(expected.keySet());
        allPaths.addAll(actualFiles.keySet());

        for (String relPath : allPaths) {
            LockEntry exp = expected.get(relPath);
            LockEntry act = actualFiles.get(relPath);
            if (exp == null && act != null) {
                findings.add(new Finding(
                        "ASG011",
                        Severity.ERROR,
                        "Untracked file added relative to lockfile: " + relPath,
                        new Location(relPath, 1, 1),
                        "actual_sha256=" + act.sha256(),
                        RuleCatalog.byId("ASG011").remediation()
                ));
            } else if (exp != null && act == null) {
                findings.add(new Finding(
                        "ASG011",
                        Severity.ERROR,
                        "Locked file missing from bundle: " + relPath,
                        new Location(relPath, 1, 1),
                        "expected_sha256=" + exp.sha256(),
                        RuleCatalog.byId("ASG011").remediation()
                ));
            } else if (exp != null && !exp.sha256().equals(act.sha256())) {
                findings.add(new Finding(
                        "ASG011",
                        Severity.ERROR,
                        "SHA-256 digest mismatch for locked file: " + relPath,
                        new Location(relPath, 1, 1),
                        "expected=" + exp.sha256() + ", actual=" + act.sha256(),
                        RuleCatalog.byId("ASG011").remediation()
                ));
            } else if (exp != null && exp.sizeBytes() != act.sizeBytes()) {
                findings.add(new Finding(
                        "ASG011",
                        Severity.ERROR,
                        "File size mismatch for locked file: " + relPath,
                        new Location(relPath, 1, 1),
                        "expected_bytes=" + exp.sizeBytes() + ", actual_bytes=" + act.sizeBytes(),
                        RuleCatalog.byId("ASG011").remediation()
                ));
            }
        }
        return findings;
    }

    public static Lockfile parseLockfile(String json) throws IOException {
        JsonNode root = StrictJson.readTreeStrict(json);
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("Lockfile root must be a JSON object");
        }
        JsonNode svNode = root.get("schemaVersion");
        if (svNode == null || !svNode.isInt() || svNode.asInt() != SCHEMA_VERSION) {
            throw new IllegalArgumentException("Unsupported or missing schemaVersion (expected 1)");
        }
        JsonNode algNode = root.get("algorithm");
        if (algNode == null || !algNode.isTextual() || !ALGORITHM.equalsIgnoreCase(algNode.asText())) {
            throw new IllegalArgumentException("Unsupported or missing algorithm (expected 'sha256')");
        }
        String generatedAt = root.has("generatedAt") && root.get("generatedAt").isTextual()
                ? root.get("generatedAt").asText()
                : "";
        JsonNode filesNode = root.get("files");
        if (filesNode == null || !filesNode.isArray()) {
            throw new IllegalArgumentException("Missing or non-array 'files' field in lockfile");
        }
        List<LockEntry> entries = new ArrayList<>();
        for (int i = 0; i < filesNode.size(); i++) {
            JsonNode item = filesNode.get(i);
            if (!item.isObject()) {
                throw new IllegalArgumentException("Lockfile entry at index " + i + " is not an object");
            }
            JsonNode pathNode = item.get("path");
            JsonNode sizeNode = item.get("sizeBytes");
            JsonNode hashNode = item.get("sha256");
            if (pathNode == null || !pathNode.isTextual() || pathNode.asText().isBlank()) {
                throw new IllegalArgumentException("Lockfile entry at index " + i + " missing string 'path'");
            }
            if (sizeNode == null || !sizeNode.isIntegralNumber() || sizeNode.asLong() < 0) {
                throw new IllegalArgumentException("Lockfile entry '" + pathNode.asText() + "' has invalid 'sizeBytes'");
            }
            if (hashNode == null || !hashNode.isTextual() || !SHA256_HEX.matcher(hashNode.asText()).matches()) {
                throw new IllegalArgumentException("Lockfile entry '" + pathNode.asText() + "' has invalid lowercase SHA-256 digest");
            }
            entries.add(new LockEntry(pathNode.asText(), sizeNode.asLong(), hashNode.asText()));
        }
        return new Lockfile(SCHEMA_VERSION, ALGORITHM, generatedAt, entries.size(), List.copyOf(entries));
    }

    public static String sha256File(Path file) throws IOException {
        MessageDigest md = newSha256();
        byte[] buf = new byte[8192];
        try (InputStream in = Files.newInputStream(file)) {
            int n;
            while ((n = in.read(buf)) >= 0) {
                if (n > 0) {
                    md.update(buf, 0, n);
                }
            }
        }
        return HEX.formatHex(md.digest());
    }

    public static String sha256Bytes(byte[] bytes) {
        return HEX.formatHex(newSha256().digest(bytes));
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", e);
        }
    }

    private static void validateDirectory(Path dir) throws IOException {
        if (dir == null || !Files.exists(dir) || !Files.isDirectory(dir)) {
            throw new IOException("Bundle directory does not exist or is not a directory: " + dir);
        }
    }

    public static String toRelativeUnix(Path root, Path child) {
        return root.relativize(child).toString().replace('\\', '/');
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }
}
