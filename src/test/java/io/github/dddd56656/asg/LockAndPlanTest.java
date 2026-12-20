package io.github.dddd56656.asg;

import io.github.dddd56656.asg.Models.Finding;
import io.github.dddd56656.asg.Models.InstallPlan;
import io.github.dddd56656.asg.Models.Lockfile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LockAndPlanTest {

    @TempDir
    Path tempDir;

    @Test
    void lockfileRoundTripAndDriftDetection() throws IOException {
        Path bundle = tempDir.resolve("bundle");
        Files.createDirectories(bundle.resolve("sub"));
        Files.writeString(bundle.resolve("b.txt"), "beta\n", StandardCharsets.UTF_8);
        Files.writeString(bundle.resolve("sub/a.txt"), "alpha\n", StandardCharsets.UTF_8);

        Lockfile lf = LockfileManager.generate(bundle);
        assertEquals(2, lf.fileCount());
        assertEquals(List.of("b.txt", "sub/a.txt"), lf.files().stream().map(Models.LockEntry::path).toList());

        Path lockPath = bundle.resolve("skills-lock.json");
        LockfileManager.writeLockfile(lf, lockPath);

        assertTrue(LockfileManager.verifyDirectory(bundle, lockPath).isEmpty());

        // Mutate, delete, and add files -> all 3 detected as ASG011
        Files.writeString(bundle.resolve("b.txt"), "beta-modified\n", StandardCharsets.UTF_8);
        Files.delete(bundle.resolve("sub/a.txt"));
        Files.writeString(bundle.resolve("extra.txt"), "intruder\n", StandardCharsets.UTF_8);

        List<Finding> drift = LockfileManager.verifyDirectory(bundle, lockPath);
        assertEquals(3, drift.size());
        assertTrue(drift.stream().allMatch(f -> "ASG011".equals(f.ruleId())));

        // Malformed lockfile -> ASG011
        Path badLock = tempDir.resolve("bad-lock.json");
        Files.writeString(badLock, "{\"schemaVersion\":99,\"algorithm\":\"md5\",\"files\":[]}", StandardCharsets.UTF_8);
        List<Finding> malformed = LockfileManager.verifyDirectory(bundle, badLock);
        assertEquals(1, malformed.size());
        assertEquals("ASG011", malformed.get(0).ruleId());
    }

    @Test
    void dryRunPlanIsReadOnlyAndGeneratesReverseRollback() throws IOException {
        Path target = tempDir.resolve("target");
        Path candidate = tempDir.resolve("candidate");
        Files.createDirectories(target);
        Files.createDirectories(candidate);

        Files.writeString(target.resolve("keep.txt"), "same\n", StandardCharsets.UTF_8);
        Files.writeString(target.resolve("mod.txt"), "old\n", StandardCharsets.UTF_8);
        Files.writeString(target.resolve("drop.txt"), "gone\n", StandardCharsets.UTF_8);

        Files.writeString(candidate.resolve("keep.txt"), "same\n", StandardCharsets.UTF_8);
        Files.writeString(candidate.resolve("mod.txt"), "new\n", StandardCharsets.UTF_8);
        Files.writeString(candidate.resolve("add.txt"), "hello\n", StandardCharsets.UTF_8);

        Lockfile candLock = LockfileManager.generate(candidate);
        Path lockFile = tempDir.resolve("cand-lock.json");
        LockfileManager.writeLockfile(candLock, lockFile);

        InstallPlan plan = TransactionPlanner.plan(target, candidate, lockFile);
        assertTrue(plan.dryRun());
        assertFalse(plan.targetMutated());
        assertTrue(plan.lockVerified());
        assertEquals(1, plan.summary().add());
        assertEquals(1, plan.summary().replace());
        assertEquals(1, plan.summary().remove());
        assertEquals(1, plan.summary().unchanged());
        assertTrue(plan.summary().mutationsRequired());
        assertEquals(3, plan.rollbackSequence().size());

        // Confirm zero mutation on target directory
        assertEquals("old\n", Files.readString(target.resolve("mod.txt"), StandardCharsets.UTF_8));
        assertTrue(Files.exists(target.resolve("drop.txt")));
        assertFalse(Files.exists(target.resolve("add.txt")));
    }
}
