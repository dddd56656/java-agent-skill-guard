package io.github.dddd56656.asg;

import io.github.dddd56656.asg.Models.AuditReport;
import io.github.dddd56656.asg.Models.DemoResult;
import io.github.dddd56656.asg.Models.Finding;
import io.github.dddd56656.asg.Models.InstallPlan;
import io.github.dddd56656.asg.Models.Lockfile;
import io.github.dddd56656.asg.Models.Policy;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * CLI entry point for {@code java-agent-skill-guard} (short alias {@code asg}).
 */
public final class Main {

    public static final String TOOL_NAME = "java-agent-skill-guard";
    public static final String VERSION = "0.1.0";

    private Main() {
    }

    public static void main(String[] args) {
        PrintStream utf8Out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        PrintStream utf8Err = new PrintStream(System.err, true, StandardCharsets.UTF_8);
        int code = run(args, utf8Out, utf8Err);
        System.exit(code);
    }

    public static int run(String[] args, PrintStream out, PrintStream err) {
        if (args == null || args.length == 0) {
            err.print(usage());
            return 1;
        }

        String cmd = args[0];
        try {
            return switch (cmd) {
                case "--version", "-v", "version" -> {
                    out.println(VERSION);
                    yield 0;
                }
                case "--help", "-h", "help" -> {
                    out.print(usage());
                    yield 0;
                }
                case "rules" -> handleRules(args, out, err);
                case "audit" -> handleAudit(args, out, err);
                case "lock" -> handleLock(args, out, err);
                case "verify" -> handleVerify(args, out, err);
                case "plan" -> handlePlan(args, out, err);
                case "demo" -> handleDemo(args, out, err);
                default -> {
                    err.println("Error: Unknown command '" + cmd + "'.");
                    err.print(usage());
                    yield 1;
                }
            };
        } catch (SkillBundleAuditor.OversizedInputException e) {
            err.println("Error: Oversized input: " + e.getMessage());
            return 1;
        } catch (IllegalArgumentException | IOException e) {
            err.println("Error: " + e.getMessage());
            return 1;
        }
    }

    private static int handleRules(String[] args, PrintStream out, PrintStream err) {
        String format = "text";
        for (int i = 1; i < args.length; i++) {
            if ("--format".equals(args[i]) && i + 1 < args.length) {
                format = args[++i].toLowerCase(Locale.ROOT);
            } else {
                err.println("Error: Invalid option for rules: " + args[i]);
                return 1;
            }
        }
        return switch (format) {
            case "json" -> {
                out.print(StrictJson.writePretty(Map.of(
                        "tool", TOOL_NAME,
                        "version", VERSION,
                        "count", RuleCatalog.all().size(),
                        "rules", RuleCatalog.all()
                )));
                yield 0;
            }
            case "text" -> {
                out.print(RuleCatalog.formatText());
                yield 0;
            }
            default -> {
                err.println("Error: Unsupported rules format '" + format + "' (expected json|text).");
                yield 1;
            }
        };
    }

    private static int handleAudit(String[] args, PrintStream out, PrintStream err) throws IOException {
        if (args.length < 2) {
            err.println("Error: 'audit' requires <path>.");
            return 1;
        }
        Path target = null;
        String format = "json";
        boolean strict = false;
        Path policyPath = null;
        int maxEntries = SkillBundleAuditor.DEFAULT_MAX_ENTRIES;
        long maxBytes = SkillBundleAuditor.DEFAULT_MAX_BYTES;

        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "--format" -> format = requireValue(args, ++i, "--format").toLowerCase(Locale.ROOT);
                case "--strict" -> strict = true;
                case "--policy" -> policyPath = Path.of(requireValue(args, ++i, "--policy"));
                case "--max-entries" -> maxEntries = parsePositiveInt(requireValue(args, ++i, "--max-entries"), "--max-entries");
                case "--max-bytes" -> maxBytes = parsePositiveLong(requireValue(args, ++i, "--max-bytes"), "--max-bytes");
                default -> {
                    if (a.startsWith("-")) {
                        throw new IllegalArgumentException("Unknown option for audit: " + a);
                    }
                    if (target != null) {
                        throw new IllegalArgumentException("Unexpected extra positional argument: " + a);
                    }
                    target = Path.of(a);
                }
            }
        }
        if (target == null) {
            err.println("Error: 'audit' requires <path>.");
            return 1;
        }
        if (!"json".equals(format) && !"sarif".equals(format)) {
            throw new IllegalArgumentException("Unsupported audit format '" + format + "' (expected json|sarif).");
        }

        Policy policy = policyPath != null ? PolicyLoader.load(policyPath) : Policy.empty();
        AuditReport report = SkillBundleAuditor.audit(target, new SkillBundleAuditor.Options(maxEntries, maxBytes, policy));

        if ("sarif".equals(format)) {
            out.print(SarifWriter.toSarifJson(report));
        } else {
            out.print(StrictJson.writePretty(report));
        }

        if (strict && report.summary().total() > 0) {
            return 2;
        }
        return 0;
    }

    private static int handleLock(String[] args, PrintStream out, PrintStream err) throws IOException {
        if (args.length < 2) {
            err.println("Error: 'lock' requires <bundle-dir>.");
            return 1;
        }
        Path bundleDir = null;
        Path outFile = null;
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if ("--out".equals(a)) {
                outFile = Path.of(requireValue(args, ++i, "--out"));
            } else if (a.startsWith("-")) {
                throw new IllegalArgumentException("Unknown option for lock: " + a);
            } else if (bundleDir == null) {
                bundleDir = Path.of(a);
            } else {
                throw new IllegalArgumentException("Unexpected extra positional argument: " + a);
            }
        }
        if (bundleDir == null) {
            err.println("Error: 'lock' requires <bundle-dir>.");
            return 1;
        }
        Path resolvedOut = outFile != null ? outFile : bundleDir.resolve(LockfileManager.DEFAULT_LOCK_FILENAME);
        String skipName = LockfileManager.DEFAULT_LOCK_FILENAME;
        Path normBundle = bundleDir.toAbsolutePath().normalize();
        Path normOut = resolvedOut.toAbsolutePath().normalize();
        if (normOut.startsWith(normBundle)) {
            skipName = LockfileManager.toRelativeUnix(normBundle, normOut);
        }
        Lockfile lockfile = LockfileManager.generate(bundleDir, skipName);
        LockfileManager.writeLockfile(lockfile, resolvedOut);
        out.print(StrictJson.writePretty(lockfile));
        return 0;
    }

    private static int handleVerify(String[] args, PrintStream out, PrintStream err) throws IOException {
        if (args.length < 2) {
            err.println("Error: 'verify' requires <bundle-dir> --lock <file>.");
            return 1;
        }
        Path bundleDir = null;
        Path lockFile = null;
        String format = "json";
        boolean strict = false;

        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "--lock" -> lockFile = Path.of(requireValue(args, ++i, "--lock"));
                case "--format" -> format = requireValue(args, ++i, "--format").toLowerCase(Locale.ROOT);
                case "--strict" -> strict = true;
                default -> {
                    if (a.startsWith("-")) {
                        throw new IllegalArgumentException("Unknown option for verify: " + a);
                    }
                    if (bundleDir == null) {
                        bundleDir = Path.of(a);
                    } else {
                        throw new IllegalArgumentException("Unexpected extra positional argument: " + a);
                    }
                }
            }
        }
        if (bundleDir == null || lockFile == null) {
            err.println("Error: 'verify' requires <bundle-dir> and --lock <file>.");
            return 1;
        }
        if (!"json".equals(format) && !"sarif".equals(format)) {
            throw new IllegalArgumentException("Unsupported verify format '" + format + "' (expected json|sarif).");
        }

        List<Finding> findings = LockfileManager.verifyDirectory(bundleDir, lockFile);
        Map<String, Integer> byRule = new TreeMap<>();
        int error = 0;
        for (Finding f : findings) {
            byRule.merge(f.ruleId(), 1, Integer::sum);
            if (f.severity() == Models.Severity.ERROR) {
                error++;
            }
        }
        Models.AuditSummary summary = new Models.AuditSummary(findings.size(), error, 0, 0, 0, byRule);
        AuditReport report = new AuditReport(
                TOOL_NAME,
                VERSION,
                bundleDir.getFileName() != null ? bundleDir.getFileName().toString() : bundleDir.toString(),
                "lockfile-verification",
                0,
                0L,
                summary,
                findings,
                List.of()
        );
        if ("sarif".equals(format)) {
            out.print(SarifWriter.toSarifJson(report));
        } else {
            out.print(StrictJson.writePretty(report));
        }
        if (strict && !findings.isEmpty()) {
            return 2;
        }
        return 0;
    }

    private static int handlePlan(String[] args, PrintStream out, PrintStream err) throws IOException {
        Path targetDir = null;
        Path candidateDir = null;
        Path lockFile = null;

        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if ("--lock".equals(a)) {
                lockFile = Path.of(requireValue(args, ++i, "--lock"));
            } else if (a.startsWith("-")) {
                throw new IllegalArgumentException("Unknown option for plan: " + a);
            } else if (targetDir == null) {
                targetDir = Path.of(a);
            } else if (candidateDir == null) {
                candidateDir = Path.of(a);
            } else {
                throw new IllegalArgumentException("Unexpected extra positional argument: " + a);
            }
        }
        if (targetDir == null || candidateDir == null) {
            err.println("Error: 'plan' requires <target-dir> <candidate-dir>.");
            return 1;
        }
        InstallPlan plan = TransactionPlanner.plan(targetDir, candidateDir, lockFile);
        out.print(StrictJson.writePretty(plan));
        return 0;
    }

    private static int handleDemo(String[] args, PrintStream out, PrintStream err) throws IOException {
        if (args.length > 1) {
            err.println("Error: 'demo' accepts no extra arguments.");
            return 1;
        }
        DemoResult result = DemoRunner.run();
        out.print(StrictJson.writePretty(result));
        return result.allPassed() ? 0 : 2;
    }

    private static String requireValue(String[] args, int index, String flag) {
        if (index >= args.length) {
            throw new IllegalArgumentException("Missing value for option " + flag);
        }
        return args[index];
    }

    private static int parsePositiveInt(String raw, String flag) {
        try {
            int v = Integer.parseInt(raw);
            if (v <= 0) {
                throw new IllegalArgumentException(flag + " must be > 0, got " + v);
            }
            return v;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer for " + flag + ": " + raw);
        }
    }

    private static long parsePositiveLong(String raw, String flag) {
        try {
            long v = Long.parseLong(raw);
            if (v <= 0L) {
                throw new IllegalArgumentException(flag + " must be > 0, got " + v);
            }
            return v;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer for " + flag + ": " + raw);
        }
    }

    private static String usage() {
        return """
                java-agent-skill-guard (asg) %s
                Usage:
                  asg --version
                  asg rules [--format json|text]
                  asg audit <path> [--format json|sarif] [--strict] [--policy <file>] [--max-entries <n>] [--max-bytes <n>]
                  asg lock <bundle-dir> [--out <file>]
                  asg verify <bundle-dir> --lock <file> [--format json|sarif] [--strict]
                  asg plan <target-dir> <candidate-dir> [--lock <file>]
                  asg demo
                Exit codes: 0 ok | 1 invalid/missing/oversized input | 2 findings under --strict or failed demo
                """.formatted(VERSION);
    }
}
