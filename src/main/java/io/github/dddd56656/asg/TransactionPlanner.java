package io.github.dddd56656.asg;

import io.github.dddd56656.asg.Models.Finding;
import io.github.dddd56656.asg.Models.InstallPlan;
import io.github.dddd56656.asg.Models.LockEntry;
import io.github.dddd56656.asg.Models.PlanAction;
import io.github.dddd56656.asg.Models.PlanEntry;
import io.github.dddd56656.asg.Models.PlanSummary;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * Computes a read-only {@code --dry-run} atomic install/upgrade/rollback transaction plan
 * between a target directory and a candidate skill bundle directory. Never mutates disk.
 */
public final class TransactionPlanner {

    private TransactionPlanner() {
    }

    public static InstallPlan plan(Path targetDir, Path candidateDir, Path lockFile) throws IOException {
        if (!Files.exists(targetDir) || !Files.isDirectory(targetDir)) {
            throw new IOException("Target directory does not exist or is not a directory: " + targetDir);
        }
        if (!Files.exists(candidateDir) || !Files.isDirectory(candidateDir)) {
            throw new IOException("Candidate directory does not exist or is not a directory: " + candidateDir);
        }

        String excludeLock = LockfileManager.DEFAULT_LOCK_FILENAME;
        Map<String, LockEntry> targetEntries = LockfileManager.collectDirectoryEntries(targetDir, excludeLock);
        Map<String, LockEntry> candidateEntries = LockfileManager.collectDirectoryEntries(candidateDir, excludeLock);

        boolean lockVerified = true;
        List<String> lockIssues = new ArrayList<>();
        String lockLabel = null;
        if (lockFile != null) {
            lockLabel = lockFile.getFileName() != null ? lockFile.getFileName().toString() : lockFile.toString();
            if (!Files.exists(lockFile) || !Files.isRegularFile(lockFile)) {
                throw new IOException("Lockfile not found or not a regular file: " + lockFile);
            }
            String lockJson = Files.readString(lockFile, StandardCharsets.UTF_8);
            String candidateExclude = null;
            Path normCand = candidateDir.toAbsolutePath().normalize();
            Path normLock = lockFile.toAbsolutePath().normalize();
            if (normLock.startsWith(normCand)) {
                candidateExclude = LockfileManager.toRelativeUnix(normCand, normLock);
            }
            Map<String, LockEntry> verifyMap = candidateExclude != null
                    ? LockfileManager.collectDirectoryEntries(candidateDir, candidateExclude)
                    : candidateEntries;
            List<Finding> findings = LockfileManager.verifyEntries(verifyMap, lockJson, lockLabel);
            if (!findings.isEmpty()) {
                lockVerified = false;
                for (Finding f : findings) {
                    lockIssues.add(f.message());
                }
            }
        }

        TreeSet<String> allPaths = new TreeSet<>();
        allPaths.addAll(targetEntries.keySet());
        allPaths.addAll(candidateEntries.keySet());

        List<PlanEntry> operations = new ArrayList<>();
        List<String> rollbackSequence = new ArrayList<>();
        int add = 0;
        int replace = 0;
        int remove = 0;
        int unchanged = 0;

        for (String rel : allPaths) {
            LockEntry before = targetEntries.get(rel);
            LockEntry after = candidateEntries.get(rel);
            if (before == null && after != null) {
                add++;
                operations.add(new PlanEntry(
                        rel,
                        PlanAction.ADD.label(),
                        null,
                        after.sha256(),
                        null,
                        after.sizeBytes(),
                        "delete:" + rel
                ));
                rollbackSequence.add("delete:" + rel);
            } else if (before != null && after == null) {
                remove++;
                operations.add(new PlanEntry(
                        rel,
                        PlanAction.REMOVE.label(),
                        before.sha256(),
                        null,
                        before.sizeBytes(),
                        null,
                        "restore:" + rel + "@" + before.sha256()
                ));
                rollbackSequence.add("restore:" + rel + "@" + before.sha256());
            } else if (before != null && !before.sha256().equals(after.sha256())) {
                replace++;
                operations.add(new PlanEntry(
                        rel,
                        PlanAction.REPLACE.label(),
                        before.sha256(),
                        after.sha256(),
                        before.sizeBytes(),
                        after.sizeBytes(),
                        "restore:" + rel + "@" + before.sha256()
                ));
                rollbackSequence.add("restore:" + rel + "@" + before.sha256());
            } else if (before != null) {
                unchanged++;
                operations.add(new PlanEntry(
                        rel,
                        PlanAction.UNCHANGED.label(),
                        before.sha256(),
                        after.sha256(),
                        before.sizeBytes(),
                        after.sizeBytes(),
                        "noop"
                ));
            }
        }

        // Rollback executes in reverse deterministic order
        java.util.Collections.reverse(rollbackSequence);

        boolean mutationsRequired = (add + replace + remove) > 0;
        return new InstallPlan(
                Main.TOOL_NAME,
                Main.VERSION,
                true,
                false,
                targetDir.getFileName() != null ? targetDir.getFileName().toString() : targetDir.toString(),
                candidateDir.getFileName() != null ? candidateDir.getFileName().toString() : candidateDir.toString(),
                lockLabel,
                lockVerified,
                List.copyOf(lockIssues),
                new PlanSummary(add, replace, remove, unchanged, mutationsRequired),
                List.copyOf(operations),
                List.copyOf(rollbackSequence)
        );
    }
}
