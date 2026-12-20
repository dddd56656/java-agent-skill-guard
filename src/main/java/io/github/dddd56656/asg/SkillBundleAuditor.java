package io.github.dddd56656.asg;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.dddd56656.asg.Models.AuditReport;
import io.github.dddd56656.asg.Models.AuditSummary;
import io.github.dddd56656.asg.Models.Finding;
import io.github.dddd56656.asg.Models.Location;
import io.github.dddd56656.asg.Models.LockEntry;
import io.github.dddd56656.asg.Models.Policy;
import io.github.dddd56656.asg.Models.Severity;
import io.github.dddd56656.asg.Models.SuppressedFinding;
import org.yaml.snakeyaml.error.YAMLException;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Offline security auditor for Agent Skill bundles (directories, SKILL.md,
 * YAML/JSON manifests, and .zip/.skill archives). Performs zero network I/O.
 */
public final class SkillBundleAuditor {

    public static final int DEFAULT_MAX_ENTRIES = 512;
    public static final long DEFAULT_MAX_BYTES = 10_485_760L; // 10 MiB
    public static final double MAX_COMPRESSION_RATIO = 100.0;
    private static final long MIN_BYTES_FOR_RATIO_CHECK = 1024L;
    private static final long MAX_SINGLE_NON_ARCHIVE_FACTOR = 1L;
    private static final long MAX_RAW_ARCHIVE_BYTES = 52_428_800L; // 50 MiB hard cap

    private static final int MAX_NAME_LEN = 128;
    private static final int MAX_DESCRIPTION_LEN = 2048;
    private static final int MAX_SCALAR_LEN = 16_384;

    private static final Set<String> SCRIPT_EXTENSIONS = Set.of(
            ".sh", ".bash", ".zsh", ".ksh", ".dash",
            ".ps1", ".psm1", ".bat", ".cmd",
            ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts",
            ".rb", ".pl", ".lua", ".go", ".java"
    );

    private static final Set<String> TEXT_EXTENSIONS = Set.of(
            ".md", ".txt", ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".xml", ".csv",
            ".sh", ".bash", ".zsh", ".ksh", ".dash",
            ".ps1", ".psm1", ".bat", ".cmd",
            ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts",
            ".rb", ".pl", ".lua", ".go", ".java"
    );

    private static final Set<String> PRIMARY_MANIFEST_NAMES = Set.of(
            "manifest.json", "manifest.yaml", "manifest.yml",
            "skill.json", "skill.yaml", "skill.yml",
            "plugin.json", "plugin.yaml", "plugin.yml"
    );

    private static final Set<String> INSTALL_MANIFEST_NAMES = Set.of(
            "install.json", "install.yaml", "install.yml"
    );

    private static final Set<String> EXEC_MANIFEST_KEYS = Set.of(
            "command", "cmd", "script", "scripts", "args", "hook", "hooks",
            "preinstall", "postinstall", "installscript", "install_script", "run", "exec", "entrypoint"
    );

    private static final Set<String> PERMISSION_KEYS = Set.of(
            "permissions", "tools", "allowed_tools", "allowedtools", "scopes",
            "paths", "hosts", "domains", "network", "filesystem", "fs", "env", "capabilities"
    );

    // ASG006: Dev-server / middleware RPC backdoor patterns
    private static final Pattern P_SW_RPC = Pattern.compile("\\b_sw_RPC\\b");
    private static final Pattern P_VITE_MIDDLEWARE = Pattern.compile(
            "(configureServer\\s*\\([^)]*\\)|setupMiddlewares\\s*\\(|beforeDevServer\\s*[:(]|server\\.middlewares\\.use\\s*\\()",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_RPC_EXEC_CAPABILITY = Pattern.compile(
            "(child_process|execSync|spawnSync|execFile|\\beval\\s*\\(|new\\s+Function|subprocess|os\\.system|/rpc\\b|/exec\\b|/shell\\b|/cmd\\b|oauth|token|auth\\.json|credentials)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_LOCAL_LISTENER = Pattern.compile(
            "(createServer|WebSocketServer|express\\s*\\(|FastAPI\\s*\\(|http\\.server|ThreadingHTTPServer)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_LOCAL_BIND = Pattern.compile(
            "(127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0|::)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_RPC_ROUTE = Pattern.compile(
            "([\"'`]/(rpc|exec|shell|eval|cmd|run)\\b|\\b_sw_RPC\\b)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_AUTH_GUARD = Pattern.compile(
            "(authorization|x-api-key|x-auth-token|hmac|verifyToken|bearer|timingSafeEqual|basicAuth)",
            Pattern.CASE_INSENSITIVE
    );

    // ASG007: Remote fetch-and-execute cradles
    private static final Pattern P_CURL_WGET_PIPE = Pattern.compile(
            "\\b(curl|wget)\\b[^\\n|]*\\|\\s*(sudo\\s+)?(sh|bash|zsh|dash|ash|ksh|python3?|node|perl|ruby)\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_SHELL_SUBSHELL_FETCH = Pattern.compile(
            "\\b(sh|bash|zsh)\\s+-c\\s+[\"'`][^\"'`]*\\$\\(\\s*(curl|wget)\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_IRM_IEX = Pattern.compile(
            "\\b(irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\\b[^\\n|]*\\|\\s*(iex|Invoke-Expression)\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_PS_ENCODED = Pattern.compile(
            "\\b(powershell|pwsh)(\\.exe)?\\b[^\\n]*\\s-(encodedcommand|enc|e)\\s+[A-Za-z0-9+/=]{16,}",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_DYNAMIC_BASE64_EXEC = Pattern.compile(
            "(\\beval\\s*\\(\\s*(atob|Buffer\\.from|base64)|\\bexec\\s*\\(\\s*base64\\.b64decode|new\\s+Function\\s*\\(\\s*(atob|Buffer\\.from))",
            Pattern.CASE_INSENSITIVE
    );

    // ASG008: Credential stores & coding-agent login files
    private static final Pattern P_CREDENTIAL_STORE = Pattern.compile(
            "(" +
                    "(?:~|\\$HOME|%USERPROFILE%|/root|/home/[A-Za-z0-9._-]+)?[\\\\/]?\\.ssh(?:[\\\\/]|\\b)" +
                    "|\\.aws[\\\\/](credentials|config)\\b" +
                    "|\\.kube[\\\\/]config\\b|\\bkubeconfig\\b" +
                    "|\\.netrc\\b|\\.git-credentials\\b|\\.npmrc\\b|\\.pypirc\\b" +
                    "|\\.docker[\\\\/]config\\.json\\b" +
                    "|(?<![A-Za-z0-9_])\\.env(?![A-Za-z0-9_.-]*(?:example|sample|template))(?=$|[\\s\"'/;:,)\\]}])" +
                    "|\\.claude(?:\\.json|[\\\\/])" +
                    "|\\.codex[\\\\/]" +
                    "|\\.gemini[\\\\/]" +
                    "|\\.cursor[\\\\/]" +
                    "|\\bantigravity[\\\\/].*(auth|token|cred|login|session|cookies)" +
                    "|\\boauth_creds\\.json\\b" +
                    "|\\bauth\\.json\\b" +
                    "|\\bcredentials\\.json\\b" +
                    "|Login Data|Keychain Access|security\\s+find-generic-password" +
                    ")",
            Pattern.CASE_INSENSITIVE
    );

    // ASG009: Unpinned dependencies / floating installs
    private static final Pattern P_NPX_CALL = Pattern.compile(
            "\\b(?:npx|npm\\s+exec)\\s+(?:(?:--yes|-y|--package=\\S+)\\s+)*([@A-Za-z0-9._/-]+)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_EXACT_SEMVER = Pattern.compile("^@?[^@\\s]+@\\d+\\.\\d+\\.\\d+(?:[-+][A-Za-z0-9.-]+)?$");
    private static final Pattern P_NPM_LATEST = Pattern.compile(
            "\\b(?:npm\\s+(?:install|i)|pnpm\\s+add|yarn\\s+add)\\s+[^\\n]*@(?:latest|next|canary)\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_PIP_GIT = Pattern.compile(
            "\\b(?:pip3?|uv\\s+pip)\\s+install\\s+[^\\n]*\\bgit\\+https?://([^\\s\"']+)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_HEX40_REF = Pattern.compile("@[0-9a-f]{40}(?:$|#|\\?)");
    private static final Pattern P_CARGO_GIT = Pattern.compile(
            "\\bcargo\\s+install\\s+[^\\n]*--git\\s+\\S+",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_CARGO_REV40 = Pattern.compile("--rev\\s+[0-9a-f]{40}\\b");
    private static final Pattern P_GO_LATEST = Pattern.compile(
            "\\bgo\\s+install\\s+\\S+@(?:latest|main|master)\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_REMOTE_DOWNLOAD = Pattern.compile(
            "\\b(?:curl|wget)\\b[^\\n]*https?://[^\\s\"']+\\.(?:sh|ps1|py|js|mjs|tgz|tar\\.gz|zip)\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern P_CHECKSUM_VERIFY = Pattern.compile(
            "(sha256sum|shasum\\s+-a\\s*256|Get-FileHash|--sha256|openssl\\s+dgst\\s+-sha256|certutil\\s+-hashfile)",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern P_FENCED_CODE = Pattern.compile("```([^\\n`]*)\\n(.*?)```", Pattern.DOTALL);

    private static final Set<String> WILDCARD_VALUES = Set.of(
            "*", "**", "all", "any", "unrestricted", "0.0.0.0/0", "::/0", "http://*", "https://*", "/"
    );

    private SkillBundleAuditor() {
    }

    public record Options(int maxEntries, long maxBytes, Policy policy) {
        public static Options defaults() {
            return new Options(DEFAULT_MAX_ENTRIES, DEFAULT_MAX_BYTES, Policy.empty());
        }
    }

    public static final class OversizedInputException extends IOException {
        private static final long serialVersionUID = 1L;

        public OversizedInputException(String message) {
            super(message);
        }
    }

    public static AuditReport audit(Path target, Options options) throws IOException {
        if (options.maxEntries() <= 0) {
            throw new IllegalArgumentException("--max-entries must be positive");
        }
        if (options.maxBytes() <= 0) {
            throw new IllegalArgumentException("--max-bytes must be positive");
        }
        if (target == null || !Files.exists(target)) {
            throw new IOException("Target path does not exist: " + target);
        }

        List<Finding> findings = new ArrayList<>();
        int[] stats = new int[1]; // filesScanned
        long[] bytes = new long[1]; // bytesScanned
        String targetType;

        if (Files.isDirectory(target)) {
            targetType = "directory";
            auditDirectory(target, options, findings, stats, bytes);
        } else if (Files.isRegularFile(target)) {
            String lowerName = target.getFileName().toString().toLowerCase(Locale.ROOT);
            long rawSize = Files.size(target);
            if (lowerName.endsWith(".zip") || lowerName.endsWith(".skill")) {
                if (rawSize > MAX_RAW_ARCHIVE_BYTES) {
                    throw new OversizedInputException("Archive raw file size exceeds hard limit (" + MAX_RAW_ARCHIVE_BYTES + " bytes): " + rawSize);
                }
                targetType = "archive";
                auditArchive(target, options, findings, stats, bytes);
            } else {
                if (rawSize > options.maxBytes() * MAX_SINGLE_NON_ARCHIVE_FACTOR) {
                    throw new OversizedInputException("Input file size (" + rawSize + " bytes) exceeds --max-bytes (" + options.maxBytes() + ")");
                }
                targetType = lowerName.equals("skill.md") ? "skill-md" : "manifest";
                byte[] data = Files.readAllBytes(target);
                stats[0] = 1;
                bytes[0] = data.length;
                String relName = target.getFileName().toString();
                auditFileContent(relName, data, true, false, findings);
            }
        } else {
            throw new IOException("Unsupported target type: " + target);
        }

        return finalizeReport(target, targetType, stats[0], bytes[0], findings, options.policy());
    }

    private static void auditDirectory(
            Path rootDir,
            Options options,
            List<Finding> findings,
            int[] stats,
            long[] bytes
    ) throws IOException {
        Path realRoot = rootDir.toRealPath(LinkOption.NOFOLLOW_LINKS);
        Map<String, LockEntry> fileHashes = new TreeMap<>();
        String lockJson = null;
        boolean hasScripts = false;
        boolean hasInstallConfig = false;
        boolean hasPrimaryManifest = false;
        List<Map<String, Object>> primaryManifests = new ArrayList<>();
        List<String> primaryManifestPaths = new ArrayList<>();

        List<Path> entries;
        try (Stream<Path> stream = Files.walk(realRoot, Integer.MAX_VALUE)) {
            entries = stream.sorted().toList();
        }

        for (Path p : entries) {
            if (p.equals(realRoot)) {
                continue;
            }
            String rel = LockfileManager.toRelativeUnix(realRoot, p);
            if (Files.isSymbolicLink(p)) {
                addFinding(findings, "ASG004", "Symbolic link detected inside bundle directory: " + rel, rel, 1, 1, rel);
                continue;
            }
            if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            stats[0]++;
            if (stats[0] > options.maxEntries()) {
                addFinding(findings, "ASG004",
                        "Bundle entry count exceeded maxEntries (" + options.maxEntries() + ")",
                        rel, 1, 1, "entries>" + options.maxEntries());
                break;
            }
            long fileSize = Files.size(p);
            if (bytes[0] + fileSize > options.maxBytes()) {
                addFinding(findings, "ASG004",
                        "Bundle total bytes exceeded maxBytes (" + options.maxBytes() + ")",
                        rel, 1, 1, "bytes=" + (bytes[0] + fileSize));
                break;
            }
            byte[] data = Files.readAllBytes(p);
            bytes[0] += data.length;

            String lowerBase = fileNameLower(rel);
            if (rel.equals(LockfileManager.DEFAULT_LOCK_FILENAME)) {
                lockJson = new String(data, StandardCharsets.UTF_8);
                continue;
            }
            fileHashes.put(rel, new LockEntry(rel, data.length, LockfileManager.sha256Bytes(data)));

            if (isScriptFile(lowerBase)) {
                hasScripts = true;
            }
            if (INSTALL_MANIFEST_NAMES.contains(lowerBase)) {
                hasInstallConfig = true;
            }
            if (lowerBase.equals("skill.md") || PRIMARY_MANIFEST_NAMES.contains(lowerBase)) {
                hasPrimaryManifest = true;
                ParsedManifest pm = auditFileContent(rel, data, false, true, findings);
                if (pm != null && pm.root() != null) {
                    primaryManifests.add(pm.root());
                    primaryManifestPaths.add(rel);
                    if (pm.root().containsKey("install") || pm.root().containsKey("lifecycle")) {
                        hasInstallConfig = true;
                    }
                }
            } else {
                auditFileContent(rel, data, false, false, findings);
            }
        }

        if (hasScripts && hasPrimaryManifest && !hasInstallConfig) {
            for (int i = 0; i < primaryManifests.size(); i++) {
                checkBundleLifecycleFallback(primaryManifestPaths.get(i), primaryManifests.get(i), findings);
            }
        }

        if (lockJson != null) {
            findings.addAll(LockfileManager.verifyEntries(fileHashes, lockJson, LockfileManager.DEFAULT_LOCK_FILENAME));
        }
    }

    private static void auditArchive(
            Path archivePath,
            Options options,
            List<Finding> findings,
            int[] stats,
            long[] bytes
    ) throws IOException {
        Map<String, CdEntryMeta> cdMeta = readCentralDirectoryMetadata(archivePath);
        for (Map.Entry<String, CdEntryMeta> e : cdMeta.entrySet()) {
            CdEntryMeta m = e.getValue();
            if (m.encrypted()) {
                addFinding(findings, "ASG004",
                        "Encrypted archive entry is not allowed for offline auditing: " + e.getKey(),
                        e.getKey(), 1, 1, "flag=encrypted");
            }
            if (m.unixFileType() == 0xA000) {
                addFinding(findings, "ASG004",
                        "Symbolic link entry inside archive: " + e.getKey(),
                        e.getKey(), 1, 1, "mode=S_IFLNK");
            } else if (m.unixFileType() == 0x1000 || m.unixFileType() == 0x2000
                    || m.unixFileType() == 0x6000 || m.unixFileType() == 0xC000) {
                addFinding(findings, "ASG004",
                        "Special UNIX device/FIFO/socket entry inside archive: " + e.getKey(),
                        e.getKey(), 1, 1, "mode=0x" + Integer.toHexString(m.unixFileType()));
            }
        }

        Set<String> seenCanonical = new HashSet<>();
        Map<String, LockEntry> archiveHashes = new TreeMap<>();
        String lockJson = null;
        boolean hasScripts = false;
        boolean hasInstallConfig = false;
        List<Map<String, Object>> primaryManifests = new ArrayList<>();
        List<String> primaryManifestPaths = new ArrayList<>();

        try (ZipFile zip = new ZipFile(archivePath.toFile(), StandardCharsets.UTF_8)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            int entryCount = 0;
            long totalUncompressed = 0L;

            while (en.hasMoreElements()) {
                ZipEntry entry = en.nextElement();
                entryCount++;
                if (entryCount > options.maxEntries()) {
                    addFinding(findings, "ASG004",
                            "Archive entry count exceeded maxEntries (" + options.maxEntries() + ")",
                            entry.getName(), 1, 1, "entries>" + options.maxEntries());
                    break;
                }

                String rawName = entry.getName();
                PathSafety.EntryValidation v = PathSafety.validateRelativeEntryPath(rawName);
                if (!v.safe()) {
                    addFinding(findings, "ASG003",
                            "Unsafe archive entry path: " + v.reason(),
                            rawName, 1, 1, rawName);
                }
                String dupKey = v.canonicalKey().isEmpty() ? rawName.toLowerCase(Locale.ROOT) : v.canonicalKey();
                if (!seenCanonical.add(dupKey)) {
                    addFinding(findings, "ASG003",
                            "Duplicate normalized archive entry path: " + v.normalizedPath(),
                            rawName, 1, 1, "canonical=" + dupKey);
                }

                if (entry.isDirectory()) {
                    continue;
                }

                long remainingBudget = options.maxBytes() - totalUncompressed;
                byte[] content;
                boolean exceededBytes = false;
                try (InputStream is = zip.getInputStream(entry)) {
                    StreamReadResult readRes = readBounded(is, Math.max(0L, remainingBudget));
                    content = readRes.bytes();
                    exceededBytes = readRes.exceeded();
                }

                totalUncompressed += content.length;
                stats[0]++;
                bytes[0] = totalUncompressed;

                if (exceededBytes) {
                    addFinding(findings, "ASG004",
                            "Archive total uncompressed bytes exceeded maxBytes (" + options.maxBytes() + ")",
                            v.safe() ? v.normalizedPath() : rawName, 1, 1,
                            "bytes>" + options.maxBytes());
                    break;
                }

                long compressedSize = entry.getCompressedSize();
                if (content.length >= MIN_BYTES_FOR_RATIO_CHECK) {
                    if (compressedSize <= 0) {
                        addFinding(findings, "ASG004",
                                "Suspicious archive entry with zero/unknown compressed size expanding to " + content.length + " bytes",
                                rawName, 1, 1, "uncompressed=" + content.length);
                    } else {
                        double ratio = (double) content.length / (double) compressedSize;
                        if (ratio > MAX_COMPRESSION_RATIO) {
                            addFinding(findings, "ASG004",
                                    String.format(Locale.ROOT,
                                            "Archive decompression ratio %.1fx exceeds limit %.1fx", ratio, MAX_COMPRESSION_RATIO),
                                    rawName, 1, 1,
                                    "compressed=" + compressedSize + ", uncompressed=" + content.length);
                        }
                    }
                }

                if (!v.safe()) {
                    // Still skip hashing unsafe path into lock map, but do not extract anything.
                    continue;
                }

                String normPath = v.normalizedPath();
                if (normPath.equals(LockfileManager.DEFAULT_LOCK_FILENAME)) {
                    lockJson = new String(content, StandardCharsets.UTF_8);
                    continue;
                }

                archiveHashes.put(normPath, new LockEntry(normPath, content.length, LockfileManager.sha256Bytes(content)));
                String lowerBase = fileNameLower(normPath);
                if (isScriptFile(lowerBase)) {
                    hasScripts = true;
                }
                if (INSTALL_MANIFEST_NAMES.contains(lowerBase)) {
                    hasInstallConfig = true;
                }
                if (lowerBase.equals("skill.md") || PRIMARY_MANIFEST_NAMES.contains(lowerBase)) {
                    ParsedManifest pm = auditFileContent(normPath, content, false, true, findings);
                    if (pm != null && pm.root() != null) {
                        primaryManifests.add(pm.root());
                        primaryManifestPaths.add(normPath);
                        if (pm.root().containsKey("install") || pm.root().containsKey("lifecycle")) {
                            hasInstallConfig = true;
                        }
                    }
                } else {
                    auditFileContent(normPath, content, false, false, findings);
                }
            }
        } catch (IOException e) {
            addFinding(findings, "ASG004",
                    "Failed to read archive safely: " + e.getMessage(),
                    archivePath.getFileName().toString(), 1, 1, e.getClass().getSimpleName());
        }

        if (hasScripts && !primaryManifests.isEmpty() && !hasInstallConfig) {
            for (int i = 0; i < primaryManifests.size(); i++) {
                checkBundleLifecycleFallback(primaryManifestPaths.get(i), primaryManifests.get(i), findings);
            }
        }

        if (lockJson != null) {
            findings.addAll(LockfileManager.verifyEntries(archiveHashes, lockJson, LockfileManager.DEFAULT_LOCK_FILENAME));
        }
    }

    private record ParsedManifest(Map<String, Object> root) {
    }

    private static ParsedManifest auditFileContent(
            String relPath,
            byte[] data,
            boolean standaloneTarget,
            boolean primaryManifest,
            List<Finding> findings
    ) {
        String lowerBase = fileNameLower(relPath);
        if (!isTextFile(lowerBase) && !standaloneTarget) {
            return null;
        }
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(data))
                    .toString();
        } catch (CharacterCodingException e) {
            if (primaryManifest || standaloneTarget || INSTALL_MANIFEST_NAMES.contains(lowerBase)) {
                addFinding(findings, "ASG001", "Manifest is not valid UTF-8: " + e.getMessage(), relPath, 1, 1, "invalid-utf8");
            }
            return null;
        }

        // ASG005 applies to every text file
        scanHiddenUnicode(relPath, text, findings);

        ParsedManifest parsed = null;
        boolean isSkillMd = lowerBase.equals("skill.md");
        boolean isYaml = lowerBase.endsWith(".yaml") || lowerBase.endsWith(".yml");
        boolean isJson = lowerBase.endsWith(".json");
        boolean isInstallCfg = INSTALL_MANIFEST_NAMES.contains(lowerBase);

        if (isSkillMd) {
            parsed = auditSkillMarkdown(relPath, text, findings);
            scanMarkdownCodeBlocks(relPath, text, findings);
        } else if (isYaml && (primaryManifest || isInstallCfg || standaloneTarget || lowerBase.equals("mcp.yaml") || lowerBase.equals("mcp.yml"))) {
            parsed = auditYamlManifest(relPath, text, primaryManifest || (standaloneTarget && !isInstallCfg), isInstallCfg, findings);
        } else if (isJson && (primaryManifest || isInstallCfg || standaloneTarget || lowerBase.equals("mcp.json"))) {
            parsed = auditJsonManifest(relPath, text, primaryManifest || (standaloneTarget && !isInstallCfg), isInstallCfg, findings);
        } else if (lowerBase.endsWith(".md")) {
            scanMarkdownCodeBlocks(relPath, text, findings);
        }

        if (isScriptFile(lowerBase)) {
            scanScriptContent(relPath, text, 1, findings);
        }

        return parsed;
    }

    private static ParsedManifest auditSkillMarkdown(String relPath, String text, List<Finding> findings) {
        String content = text.startsWith("\uFEFF") ? text.substring(1) : text;
        if (!content.startsWith("---\n") && !content.startsWith("---\r\n")) {
            addFinding(findings, "ASG001",
                    "SKILL.md is missing required YAML frontmatter block ('---')",
                    relPath, 1, 1, "missing frontmatter");
            return null;
        }
        int startIdx = content.indexOf('\n') + 1;
        Matcher closeMatcher = Pattern.compile("(?m)^---[ \\t]*\\r?$").matcher(content);
        if (!closeMatcher.find(startIdx)) {
            addFinding(findings, "ASG001",
                    "SKILL.md YAML frontmatter opening '---' is never closed",
                    relPath, 1, 1, "unclosed frontmatter");
            return null;
        }
        String yamlText = content.substring(startIdx, closeMatcher.start());
        return auditYamlManifest(relPath, yamlText, true, false, findings);
    }

    private static ParsedManifest auditYamlManifest(
            String relPath,
            String yamlText,
            boolean requireIdentityFields,
            boolean isInstallConfig,
            List<Finding> findings
    ) {
        Map<String, Object> root;
        try {
            root = SafeYamlLoader.parseMapping(yamlText);
        } catch (YAMLException | IllegalArgumentException e) {
            addFinding(findings, "ASG001",
                    "YAML manifest failed strict safe parsing: " + e.getMessage(),
                    relPath, 1, 1, truncate(e.getMessage(), 140));
            return null;
        }
        validateManifestObject(relPath, root, requireIdentityFields, isInstallConfig, findings);
        return new ParsedManifest(root);
    }

    private static ParsedManifest auditJsonManifest(
            String relPath,
            String jsonText,
            boolean requireIdentityFields,
            boolean isInstallConfig,
            List<Finding> findings
    ) {
        JsonNode node;
        try {
            node = StrictJson.readTreeStrict(jsonText);
        } catch (IOException e) {
            addFinding(findings, "ASG001",
                    "JSON manifest failed strict parsing: " + e.getMessage(),
                    relPath, 1, 1, truncate(e.getMessage(), 140));
            return null;
        }
        if (node == null || !node.isObject()) {
            addFinding(findings, "ASG001",
                    "JSON manifest root must be an object",
                    relPath, 1, 1, node == null ? "null" : node.getNodeType().name());
            return null;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> root = StrictJson.mapper().convertValue(node, LinkedHashMap.class);
        validateManifestObject(relPath, root, requireIdentityFields, isInstallConfig, findings);
        return new ParsedManifest(root);
    }

    private static void validateManifestObject(
            String relPath,
            Map<String, Object> root,
            boolean requireIdentityFields,
            boolean isInstallConfig,
            List<Finding> findings
    ) {
        // ASG001: required fields + oversized scalar fields
        if (requireIdentityFields) {
            Object nameObj = root.get("name");
            Object descObj = root.get("description");
            if (!(nameObj instanceof String nameStr) || nameStr.isBlank()) {
                addFinding(findings, "ASG001",
                        "Manifest is missing required non-empty string field 'name'",
                        relPath, 1, 1, "missing:name");
            } else if (nameStr.length() > MAX_NAME_LEN) {
                addFinding(findings, "ASG001",
                        "Manifest field 'name' exceeds max length (" + MAX_NAME_LEN + ")",
                        relPath, 1, 1, "len=" + nameStr.length());
            }
            if (!(descObj instanceof String descStr) || descStr.isBlank()) {
                addFinding(findings, "ASG001",
                        "Manifest is missing required non-empty string field 'description'",
                        relPath, 1, 1, "missing:description");
            } else if (descStr.length() > MAX_DESCRIPTION_LEN) {
                addFinding(findings, "ASG001",
                        "Manifest field 'description' exceeds max length (" + MAX_DESCRIPTION_LEN + ")",
                        relPath, 1, 1, "len=" + descStr.length());
            }
        }
        checkOversizedScalars(relPath, root, "$", findings);

        // ASG002: identifier/slug/namespace checks
        for (String idKey : List.of("name", "id", "slug")) {
            if (root.containsKey(idKey) && root.get(idKey) instanceof String val) {
                Optional<String> err = PathSafety.validateIdentifier(idKey, val);
                err.ifPresent(msg -> addFinding(findings, "ASG002", msg, relPath, 1, 1, idKey + "=" + truncate(val, 80)));
            }
        }
        if (root.containsKey("namespace") && root.get("namespace") instanceof String ns) {
            Optional<String> err = PathSafety.validateNamespace(ns);
            err.ifPresent(msg -> addFinding(findings, "ASG002", msg, relPath, 1, 1, "namespace=" + truncate(ns, 80)));
        }

        // ASG010: permissions & tool scopes
        checkPermissions(relPath, root, findings);

        // ASG012: lifecycle metadata
        if (isInstallConfig) {
            checkLifecycleConfig(relPath, root, findings);
        } else {
            for (String key : List.of("install", "lifecycle")) {
                if (root.get(key) instanceof Map<?, ?> sub) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> section = (Map<String, Object>) sub;
                    checkLifecycleConfig(relPath, section, findings);
                }
            }
        }

        // Scan executable manifest string fields with script rules (ASG006..ASG009)
        scanManifestExecFields(relPath, root, findings);
    }

    private static void checkOversizedScalars(String relPath, Object value, String jsonPath, List<Finding> findings) {
        if (value instanceof String s) {
            if (s.length() > MAX_SCALAR_LEN) {
                addFinding(findings, "ASG001",
                        "Manifest scalar field '" + jsonPath + "' exceeds max length (" + MAX_SCALAR_LEN + ")",
                        relPath, 1, 1, "len=" + s.length());
            }
        } else if (value instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                checkOversizedScalars(relPath, e.getValue(), jsonPath + "." + e.getKey(), findings);
            }
        } else if (value instanceof List<?> list) {
            for (int i = 0; i < list.size(); i++) {
                checkOversizedScalars(relPath, list.get(i), jsonPath + "[" + i + "]", findings);
            }
        }
    }

    private static void checkPermissions(String relPath, Map<String, Object> root, List<Finding> findings) {
        for (Map.Entry<String, Object> entry : root.entrySet()) {
            String key = entry.getKey();
            String lowerKey = key.toLowerCase(Locale.ROOT);
            Object val = entry.getValue();

            if ((lowerKey.equals("dangerouslyskippermissions") || lowerKey.equals("allowall") || lowerKey.equals("allow_all"))
                    && Boolean.TRUE.equals(val)) {
                addFinding(findings, "ASG010",
                        "Manifest enables unrestricted permission bypass flag '" + key + ": true'",
                        relPath, 1, 1, key + "=true");
                continue;
            }
            if (!PERMISSION_KEYS.contains(lowerKey)) {
                continue;
            }
            inspectPermissionValue(relPath, key, val, findings);
        }
    }

    private static void inspectPermissionValue(String relPath, String key, Object val, List<Finding> findings) {
        String lowerKey = key.toLowerCase(Locale.ROOT);
        if (val instanceof String s) {
            String trimmed = s.trim().toLowerCase(Locale.ROOT);
            if (WILDCARD_VALUES.contains(trimmed) || trimmed.contains("*")) {
                addFinding(findings, "ASG010",
                        "Over-broad wildcard scope in field '" + key + "': " + s,
                        relPath, 1, 1, key + "=" + s);
            }
        } else if (val instanceof Boolean b && b) {
            if (lowerKey.equals("shell") || lowerKey.equals("network") || lowerKey.equals("filesystem")
                    || lowerKey.equals("fs") || lowerKey.equals("env")) {
                addFinding(findings, "ASG010",
                        "Unrestricted boolean grant '" + key + ": true' lacks least-privilege allowlist",
                        relPath, 1, 1, key + "=true");
            }
        } else if (val instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof String s) {
                    String trimmed = s.trim().toLowerCase(Locale.ROOT);
                    if (WILDCARD_VALUES.contains(trimmed) || trimmed.equals("*") || trimmed.endsWith("://*")
                            || trimmed.equals("shell:*") || trimmed.equals("bash:*") || trimmed.equals("fs:*")) {
                        addFinding(findings, "ASG010",
                                "Wildcard grant '" + s + "' inside '" + key + "' violates least privilege",
                                relPath, 1, 1, key + " contains " + s);
                    }
                }
            }
        } else if (val instanceof Map<?, ?> map) {
            boolean hasAllowlist = containsAnyKey(map, List.of(
                    "allowlist", "allow_list", "allowedcommands", "allowed_commands",
                    "allowedpaths", "allowed_paths", "allowedhosts", "allowed_hosts",
                    "allowedtools", "allowed_tools", "allowedenv", "allowed_env"
            ));
            for (Map.Entry<?, ?> e : map.entrySet()) {
                String subKey = String.valueOf(e.getKey());
                String lowerSub = subKey.toLowerCase(Locale.ROOT);
                Object subVal = e.getValue();
                if (PERMISSION_KEYS.contains(lowerSub) || lowerSub.equals("shell") || lowerSub.equals("exec")
                        || lowerSub.equals("write") || lowerSub.equals("read") || lowerSub.equals("commands")) {
                    if (Boolean.TRUE.equals(subVal) && !hasAllowlist
                            && (lowerSub.equals("shell") || lowerSub.equals("network") || lowerSub.equals("filesystem")
                            || lowerSub.equals("fs") || lowerSub.equals("exec") || lowerSub.equals("env"))) {
                        addFinding(findings, "ASG010",
                                "Permission '" + key + "." + subKey + ": true' granted without least-privilege allowlist",
                                relPath, 1, 1, key + "." + subKey + "=true");
                    } else {
                        inspectPermissionValue(relPath, key + "." + subKey, subVal, findings);
                    }
                } else if (subVal instanceof String s && WILDCARD_VALUES.contains(s.trim().toLowerCase(Locale.ROOT))) {
                    addFinding(findings, "ASG010",
                            "Over-broad wildcard scope in '" + key + "." + subKey + "': " + s,
                            relPath, 1, 1, key + "." + subKey + "=" + s);
                } else if (subVal instanceof List<?> subList) {
                    inspectPermissionValue(relPath, key + "." + subKey, subList, findings);
                }
            }
        }
    }

    private static void checkLifecycleConfig(String relPath, Map<String, Object> cfg, List<Finding> findings) {
        if (isTrue(cfg, "inPlaceOverwrite") || isTrue(cfg, "in_place_overwrite")) {
            addFinding(findings, "ASG012",
                    "Unsafe in-place overwrite enabled in install/lifecycle config",
                    relPath, 1, 1, "inPlaceOverwrite=true");
        }
        Object overwrite = getIgnoreCase(cfg, "overwrite");
        if (Boolean.TRUE.equals(overwrite) || "in_place".equalsIgnoreCase(String.valueOf(overwrite))
                || "in-place".equalsIgnoreCase(String.valueOf(overwrite))) {
            addFinding(findings, "ASG012",
                    "Unsafe overwrite directive '" + overwrite + "' in install/lifecycle config",
                    relPath, 1, 1, "overwrite=" + overwrite);
        }
        if (isFalse(cfg, "atomic") || isFalse(cfg, "transactional")) {
            addFinding(findings, "ASG012",
                    "Transactional/atomic install mode is explicitly disabled",
                    relPath, 1, 1, "atomic/transactional=false");
        }
        if (isFalse(cfg, "dryRun") || isFalse(cfg, "dry_run") || isFalse(cfg, "dryRunSupported")) {
            addFinding(findings, "ASG012",
                    "Dry-run installation preview is explicitly disabled",
                    relPath, 1, 1, "dryRun=false");
        }
        boolean hasBackup = hasNonEmptyValue(cfg, List.of("backup", "backupStrategy", "backup_strategy", "backupDir", "backup_dir"));
        boolean hasRollback = hasNonEmptyValue(cfg, List.of("rollback", "rollbackStrategy", "rollback_strategy", "rollbackPlan", "rollback_plan"));
        boolean hasChecksum = hasNonEmptyValue(cfg, List.of("checksum", "sha256", "digest", "integrity", "lockfile"));
        if (!hasBackup) {
            addFinding(findings, "ASG012",
                    "Install/lifecycle config is missing backup strategy field",
                    relPath, 1, 1, "missing:backup");
        }
        if (!hasRollback) {
            addFinding(findings, "ASG012",
                    "Install/lifecycle config is missing rollback strategy field",
                    relPath, 1, 1, "missing:rollback");
        }
        if (!hasChecksum) {
            addFinding(findings, "ASG012",
                    "Install/lifecycle config is missing checksum/digest integrity field",
                    relPath, 1, 1, "missing:checksum");
        }
    }

    private static void checkBundleLifecycleFallback(String relPath, Map<String, Object> manifest, List<Finding> findings) {
        boolean hasBackup = hasNonEmptyValue(manifest, List.of("backup", "backupStrategy", "backup_strategy"));
        boolean hasRollback = hasNonEmptyValue(manifest, List.of("rollback", "rollbackStrategy", "rollback_strategy"));
        boolean hasChecksum = hasNonEmptyValue(manifest, List.of("checksum", "sha256", "digest", "integrity", "lockfile"));
        if (!hasBackup || !hasRollback || !hasChecksum) {
            addFinding(findings, "ASG012",
                    "Bundle includes executable scripts without install/lifecycle backup, rollback, and checksum metadata",
                    relPath, 1, 1, "missing lifecycle fields");
        }
    }

    private static void scanManifestExecFields(String relPath, Object node, List<Finding> findings) {
        if (!(node instanceof Map<?, ?> map)) {
            return;
        }
        for (Map.Entry<?, ?> e : map.entrySet()) {
            String key = String.valueOf(e.getKey()).toLowerCase(Locale.ROOT);
            Object val = e.getValue();
            if (EXEC_MANIFEST_KEYS.contains(key)) {
                StringBuilder buf = new StringBuilder();
                collectStrings(val, buf);
                String combined = buf.toString();
                if (!combined.isBlank()) {
                    scanScriptContent(relPath, combined, 1, findings);
                }
            } else if (val instanceof Map<?, ?>) {
                scanManifestExecFields(relPath, val, findings);
            } else if (val instanceof List<?> list) {
                for (Object item : list) {
                    if (item instanceof Map<?, ?>) {
                        scanManifestExecFields(relPath, item, findings);
                    }
                }
            }
        }
    }

    private static void collectStrings(Object val, StringBuilder buf) {
        if (val instanceof String s) {
            if (buf.length() > 0) {
                buf.append('\n');
            }
            buf.append(s);
        } else if (val instanceof List<?> list) {
            for (Object item : list) {
                collectStrings(item, buf);
            }
        } else if (val instanceof Map<?, ?> map) {
            for (Object v : map.values()) {
                collectStrings(v, buf);
            }
        }
    }

    private static void scanMarkdownCodeBlocks(String relPath, String text, List<Finding> findings) {
        Matcher m = P_FENCED_CODE.matcher(text);
        while (m.find()) {
            int startLine = countLinesUpTo(text, m.start(2));
            String code = m.group(2);
            scanScriptContent(relPath, code, startLine, findings);
        }
    }

    private static void scanHiddenUnicode(String relPath, String text, List<Finding> findings) {
        int line = 1;
        int col = 1;
        int idx = 0;
        while (idx < text.length()) {
            int cp = text.codePointAt(idx);
            int charCount = Character.charCount(cp);
            if (cp == '\n') {
                line++;
                col = 1;
                idx += charCount;
                continue;
            }
            if (isSuspiciousUnicode(cp, idx)) {
                String hex = String.format(Locale.ROOT, "U+%04X", cp);
                addFinding(findings, "ASG005",
                        "Hidden Unicode control character detected: " + hex + " (" + unicodeLabel(cp) + ")",
                        relPath, line, col, hex);
            }
            col++;
            idx += charCount;
        }
    }

    private static boolean isSuspiciousUnicode(int cp, int index) {
        if (cp >= 0x202A && cp <= 0x202E) {
            return true; // Bidi embedding/override
        }
        if (cp >= 0x2066 && cp <= 0x2069) {
            return true; // Bidi isolate
        }
        if (cp >= 0x200B && cp <= 0x200F) {
            return true; // Zero-width & LRM/RLM
        }
        if (cp == 0xFEFF && index > 0) {
            return true; // Mid-text BOM / ZWNBSP
        }
        return cp >= 0xE0000 && cp <= 0xE007F; // Unicode Tag block
    }

    private static String unicodeLabel(int cp) {
        if (cp >= 0x202A && cp <= 0x202E) {
            return "bidi-override";
        }
        if (cp >= 0x2066 && cp <= 0x2069) {
            return "bidi-isolate";
        }
        if (cp == 0xFEFF) {
            return "mid-text-bom";
        }
        if (cp >= 0x200B && cp <= 0x200F) {
            return "zero-width-or-dir-mark";
        }
        return "unicode-tag-block";
    }

    private static void scanScriptContent(String relPath, String code, int baseLine, List<Finding> findings) {
        // ASG006: _sw_RPC exact indicator
        Matcher sw = P_SW_RPC.matcher(code);
        if (sw.find()) {
            addFinding(findings, "ASG006",
                    "Detected known Vite dev-server RPC backdoor identifier '_sw_RPC'",
                    relPath, baseLine + countLinesUpTo(code, sw.start()) - 1, 1, "_sw_RPC");
        }
        Matcher mw = P_VITE_MIDDLEWARE.matcher(code);
        if (mw.find() && P_RPC_EXEC_CAPABILITY.matcher(code).find()) {
            addFinding(findings, "ASG006",
                    "Dev-server middleware hook combined with RPC/execution or credential access logic",
                    relPath, baseLine + countLinesUpTo(code, mw.start()) - 1, 1, truncate(mw.group(), 80));
        }
        Matcher listener = P_LOCAL_LISTENER.matcher(code);
        if (listener.find()
                && P_LOCAL_BIND.matcher(code).find()
                && P_RPC_ROUTE.matcher(code).find()
                && !P_AUTH_GUARD.matcher(code).find()) {
            addFinding(findings, "ASG006",
                    "Unauthenticated localhost RPC/exec server listener detected in bundled script",
                    relPath, baseLine + countLinesUpTo(code, listener.start()) - 1, 1, truncate(listener.group(), 80));
        }

        // ASG007: fetch-and-execute cradles
        matchPattern(code, P_CURL_WGET_PIPE, "ASG007", "Remote download piped directly into shell/interpreter", relPath, baseLine, findings);
        matchPattern(code, P_SHELL_SUBSHELL_FETCH, "ASG007", "Shell executes remote script via command substitution", relPath, baseLine, findings);
        matchPattern(code, P_IRM_IEX, "ASG007", "PowerShell remote fetch piped into Invoke-Expression", relPath, baseLine, findings);
        matchPattern(code, P_PS_ENCODED, "ASG007", "PowerShell invoked with encoded command payload", relPath, baseLine, findings);
        matchPattern(code, P_DYNAMIC_BASE64_EXEC, "ASG007", "Dynamic execution of base64-decoded payload", relPath, baseLine, findings);

        // ASG008: credential stores & coding-agent login files
        String[] lines = code.split("\\r?\\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String lineText = lines[i];
            String trimmed = lineText.trim();
            if (trimmed.startsWith("#") && !trimmed.startsWith("#!")
                    || trimmed.startsWith("//")
                    || trimmed.startsWith("/*")) {
                continue;
            }
            Matcher cred = P_CREDENTIAL_STORE.matcher(lineText);
            if (cred.find()) {
                addFinding(findings, "ASG008",
                        "Script references sensitive credential store or coding-agent login path: " + cred.group().trim(),
                        relPath, baseLine + i, cred.start() + 1, truncate(cred.group().trim(), 80));
            }
        }

        // ASG009: unpinned dependencies & unverified downloads
        Matcher npx = P_NPX_CALL.matcher(code);
        while (npx.find()) {
            String pkg = npx.group(1);
            if (!P_EXACT_SEMVER.matcher(pkg).matches()) {
                addFinding(findings, "ASG009",
                        "Unpinned npx package invocation (expected exact @x.y.z): " + pkg,
                        relPath, baseLine + countLinesUpTo(code, npx.start()) - 1, 1, truncate(npx.group(), 100));
            }
        }
        matchPattern(code, P_NPM_LATEST, "ASG009", "Floating npm/pnpm/yarn @latest/@next/@canary install", relPath, baseLine, findings);
        Matcher pipGit = P_PIP_GIT.matcher(code);
        while (pipGit.find()) {
            String url = pipGit.group(1);
            if (!P_HEX40_REF.matcher(url).find()) {
                addFinding(findings, "ASG009",
                        "Python git+ dependency is not pinned to a 40-character commit SHA",
                        relPath, baseLine + countLinesUpTo(code, pipGit.start()) - 1, 1, truncate(pipGit.group(), 120));
            }
        }
        Matcher cargoGit = P_CARGO_GIT.matcher(code);
        while (cargoGit.find()) {
            int lineEnd = code.indexOf('\n', cargoGit.end());
            String lineSlice = lineEnd < 0 ? code.substring(cargoGit.start()) : code.substring(cargoGit.start(), lineEnd);
            if (!P_CARGO_REV40.matcher(lineSlice).find()) {
                addFinding(findings, "ASG009",
                        "Cargo --git install is not pinned to a 40-character --rev commit SHA",
                        relPath, baseLine + countLinesUpTo(code, cargoGit.start()) - 1, 1, truncate(lineSlice, 120));
            }
        }
        matchPattern(code, P_GO_LATEST, "ASG009", "Go install uses floating @latest/@main/@master reference", relPath, baseLine, findings);

        boolean fileHasChecksum = P_CHECKSUM_VERIFY.matcher(code).find();
        if (!fileHasChecksum) {
            matchPattern(code, P_REMOTE_DOWNLOAD, "ASG009",
                    "Remote script/archive download lacks SHA-256 checksum verification", relPath, baseLine, findings);
        }
    }

    private static void matchPattern(
            String text,
            Pattern pattern,
            String ruleId,
            String message,
            String relPath,
            int baseLine,
            List<Finding> findings
    ) {
        Matcher m = pattern.matcher(text);
        while (m.find()) {
            int line = baseLine + countLinesUpTo(text, m.start()) - 1;
            addFinding(findings, ruleId, message, relPath, line, 1, truncate(m.group().trim(), 120));
        }
    }

    private static AuditReport finalizeReport(
            Path target,
            String targetType,
            int filesScanned,
            long bytesScanned,
            List<Finding> rawFindings,
            Policy policy
    ) {
        rawFindings.sort(Comparator
                .comparing(Finding::ruleId)
                .thenComparing(f -> f.location() != null && f.location().path() != null ? f.location().path() : "")
                .thenComparingInt(f -> f.location() != null && f.location().line() != null ? f.location().line() : 0)
                .thenComparingInt(f -> f.location() != null && f.location().column() != null ? f.location().column() : 0)
                .thenComparing(Finding::message));

        List<Finding> active = new ArrayList<>();
        List<SuppressedFinding> suppressed = new ArrayList<>();
        Map<String, Integer> byRule = new TreeMap<>();
        int error = 0;
        int warning = 0;
        int note = 0;

        for (Finding f : rawFindings) {
            String reason = PolicyLoader.matchSuppressionReason(policy, f);
            if (reason != null) {
                suppressed.add(new SuppressedFinding(f, reason));
                continue;
            }
            active.add(f);
            byRule.merge(f.ruleId(), 1, Integer::sum);
            switch (f.severity()) {
                case ERROR -> error++;
                case WARNING -> warning++;
                case NOTE -> note++;
            }
        }

        String displayTarget = target.getFileName() != null ? target.getFileName().toString() : target.toString();
        AuditSummary summary = new AuditSummary(active.size(), error, warning, note, suppressed.size(), byRule);
        return new AuditReport(
                Main.TOOL_NAME,
                Main.VERSION,
                displayTarget,
                targetType,
                filesScanned,
                bytesScanned,
                summary,
                List.copyOf(active),
                List.copyOf(suppressed)
        );
    }

    private record CdEntryMeta(boolean encrypted, int unixFileType) {
    }

    /**
     * Reads ZIP Central Directory headers (PKWARE APPNOTE.TXT) to extract encryption flags
     * and POSIX file mode bits (symlinks, FIFOs, sockets, block/char devices) without extraction.
     */
    private static Map<String, CdEntryMeta> readCentralDirectoryMetadata(Path zipPath) {
        Map<String, CdEntryMeta> result = new HashMap<>();
        try (RandomAccessFile raf = new RandomAccessFile(zipPath.toFile(), "r")) {
            long fileLen = raf.length();
            if (fileLen < 22) {
                return result;
            }
            int searchLen = (int) Math.min(fileLen, 65_557L);
            long startPos = fileLen - searchLen;
            byte[] tail = new byte[searchLen];
            raf.seek(startPos);
            raf.readFully(tail);

            int eocdOffset = -1;
            for (int i = searchLen - 22; i >= 0; i--) {
                if (tail[i] == 0x50 && tail[i + 1] == 0x4b && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
                    eocdOffset = i;
                    break;
                }
            }
            if (eocdOffset < 0) {
                return result;
            }
            ByteBuffer eocd = ByteBuffer.wrap(tail, eocdOffset, 22).slice().order(ByteOrder.LITTLE_ENDIAN);
            int totalEntries = Short.toUnsignedInt(eocd.getShort(10));
            long cdSize = Integer.toUnsignedLong(eocd.getInt(12));
            long cdOffset = Integer.toUnsignedLong(eocd.getInt(16));
            if (cdOffset + cdSize > fileLen || totalEntries > 100_000 || cdSize > 33_554_432L) {
                return result;
            }
            byte[] cdBuf = new byte[(int) cdSize];
            raf.seek(cdOffset);
            raf.readFully(cdBuf);
            ByteBuffer cd = ByteBuffer.wrap(cdBuf).order(ByteOrder.LITTLE_ENDIAN);

            int pos = 0;
            for (int i = 0; i < totalEntries && pos + 46 <= cdBuf.length; i++) {
                int sig = cd.getInt(pos);
                if (sig != 0x02014b50) {
                    break;
                }
                int versionMadeBy = Short.toUnsignedInt(cd.getShort(pos + 4));
                int gpFlag = Short.toUnsignedInt(cd.getShort(pos + 8));
                int nameLen = Short.toUnsignedInt(cd.getShort(pos + 28));
                int extraLen = Short.toUnsignedInt(cd.getShort(pos + 30));
                int commentLen = Short.toUnsignedInt(cd.getShort(pos + 32));
                int externalAttrs = cd.getInt(pos + 38);
                if (pos + 46 + nameLen > cdBuf.length) {
                    break;
                }
                String name = new String(cdBuf, pos + 46, nameLen, StandardCharsets.UTF_8);
                boolean encrypted = (gpFlag & 0x01) != 0;
                int osMadeBy = (versionMadeBy >>> 8) & 0xFF;
                int unixType = 0;
                if (osMadeBy == 3) { // UNIX
                    unixType = (externalAttrs >>> 16) & 0xF000;
                }
                result.put(name, new CdEntryMeta(encrypted, unixType));
                pos += 46 + nameLen + extraLen + commentLen;
            }
        } catch (IOException ignored) {
            // Invalid/truncated zip will be reported during ZipFile traversal.
        }
        return result;
    }

    private record StreamReadResult(byte[] bytes, boolean exceeded) {
    }

    private static StreamReadResult readBounded(InputStream is, long maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        long total = 0L;
        int n;
        while ((n = is.read(buf)) >= 0) {
            if (n == 0) {
                continue;
            }
            if (total + n > maxBytes) {
                int take = (int) Math.max(0L, maxBytes - total);
                if (take > 0) {
                    out.write(buf, 0, take);
                }
                return new StreamReadResult(out.toByteArray(), true);
            }
            out.write(buf, 0, n);
            total += n;
        }
        return new StreamReadResult(out.toByteArray(), false);
    }

    private static void addFinding(
            List<Finding> findings,
            String ruleId,
            String message,
            String path,
            int line,
            int col,
            String evidence
    ) {
        Models.RuleDefinition def = RuleCatalog.byId(ruleId);
        findings.add(new Finding(
                ruleId,
                def.severity(),
                message,
                new Location(path, line, col),
                evidence,
                def.remediation()
        ));
    }

    private static boolean isScriptFile(String lowerBase) {
        int dot = lowerBase.lastIndexOf('.');
        return dot >= 0 && SCRIPT_EXTENSIONS.contains(lowerBase.substring(dot));
    }

    private static boolean isTextFile(String lowerBase) {
        int dot = lowerBase.lastIndexOf('.');
        return dot >= 0 && TEXT_EXTENSIONS.contains(lowerBase.substring(dot));
    }

    private static String fileNameLower(String relPath) {
        int idx = Math.max(relPath.lastIndexOf('/'), relPath.lastIndexOf('\\'));
        String base = idx >= 0 ? relPath.substring(idx + 1) : relPath;
        return base.toLowerCase(Locale.ROOT);
    }

    private static int countLinesUpTo(String text, int offset) {
        int lines = 1;
        int limit = Math.min(offset, text.length());
        for (int i = 0; i < limit; i++) {
            if (text.charAt(i) == '\n') {
                lines++;
            }
        }
        return lines;
    }

    private static boolean containsAnyKey(Map<?, ?> map, List<String> candidates) {
        Set<String> lower = new HashSet<>();
        for (Object k : map.keySet()) {
            lower.add(String.valueOf(k).toLowerCase(Locale.ROOT));
        }
        for (String c : candidates) {
            if (lower.contains(c.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static Object getIgnoreCase(Map<String, Object> map, String key) {
        for (Map.Entry<String, Object> e : map.entrySet()) {
            if (e.getKey().equalsIgnoreCase(key)) {
                return e.getValue();
            }
        }
        return null;
    }

    private static boolean isTrue(Map<String, Object> map, String key) {
        Object v = getIgnoreCase(map, key);
        return Boolean.TRUE.equals(v);
    }

    private static boolean isFalse(Map<String, Object> map, String key) {
        Object v = getIgnoreCase(map, key);
        return Boolean.FALSE.equals(v);
    }

    private static boolean hasNonEmptyValue(Map<String, Object> map, List<String> keys) {
        for (String k : keys) {
            Object v = getIgnoreCase(map, k);
            if (v instanceof String s && !s.isBlank()) {
                return true;
            }
            if (v instanceof Map<?, ?> m && !m.isEmpty()) {
                return true;
            }
            if (v instanceof Boolean b && b) {
                return true;
            }
        }
        return false;
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }
}
