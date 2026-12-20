package io.github.dddd56656.asg;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CliAndSarifTest {

    @TempDir
    Path tempDir;

    private record CliOut(int code, String stdout, String stderr) {
    }

    private CliOut exec(String... args) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = Main.run(
                args,
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8)
        );
        return new CliOut(code, outBuf.toString(StandardCharsets.UTF_8), errBuf.toString(StandardCharsets.UTF_8));
    }

    @Test
    void versionAndRulesCommandsWork() throws IOException {
        CliOut ver = exec("--version");
        assertEquals(0, ver.code());
        assertEquals("0.1.0", ver.stdout().trim());

        CliOut rulesText = exec("rules");
        assertEquals(0, rulesText.code());
        assertTrue(rulesText.stdout().contains("ASG001"));
        assertTrue(rulesText.stdout().contains("ASG012"));

        CliOut rulesJson = exec("rules", "--format", "json");
        assertEquals(0, rulesJson.code());
        JsonNode root = StrictJson.readTreeStrict(rulesJson.stdout());
        assertEquals(12, root.get("count").asInt());
        assertEquals(12, root.get("rules").size());
    }

    @Test
    void auditSarifPolicyAndExitCodesWork() throws IOException {
        Path vuln = tempDir.resolve("vuln");
        Files.createDirectories(vuln);
        Files.writeString(vuln.resolve("SKILL.md"),
                "---\nname: ../admin\ndescription: bad\n---\n", StandardCharsets.UTF_8);
        Files.writeString(vuln.resolve("setup.sh"),
                "#!/bin/sh\nnpx tool@latest\n", StandardCharsets.UTF_8);

        // Non-strict exits 0 even with findings
        CliOut nonStrict = exec("audit", vuln.toString());
        assertEquals(0, nonStrict.code());

        // Strict SARIF exits 2 and matches SARIF 2.1.0 required fields
        CliOut sarif = exec("audit", vuln.toString(), "--format", "sarif", "--strict");
        assertEquals(2, sarif.code());
        JsonNode doc = StrictJson.readTreeStrict(sarif.stdout());
        assertEquals("https://json.schemastore.org/sarif-2.1.0.json", doc.get("$schema").asText());
        assertEquals("2.1.0", doc.get("version").asText());
        JsonNode run = doc.get("runs").get(0);
        assertEquals(12, run.get("tool").get("driver").get("rules").size());
        assertTrue(run.get("results").size() >= 2);
        assertTrue(run.get("invocations").get(0).get("executionSuccessful").asBoolean());

        // Suppression policy reduces active count
        Path policy = tempDir.resolve("policy.json");
        Files.writeString(policy, """
                {
                  "schemaVersion": 1,
                  "suppressions": [
                    { "ruleId": "ASG009", "path": "setup.sh", "reason": "Test suppression" }
                  ]
                }
                """, StandardCharsets.UTF_8);
        CliOut suppressed = exec("audit", vuln.toString(), "--policy", policy.toString(), "--strict");
        assertEquals(2, suppressed.code());
        JsonNode supJson = StrictJson.readTreeStrict(suppressed.stdout());
        assertEquals(1, supJson.get("summary").get("suppressed").asInt());
        assertFalse(supJson.get("summary").get("byRule").has("ASG009"));

        // Missing path exits 1
        CliOut missing = exec("audit", tempDir.resolve("does-not-exist").toString());
        assertEquals(1, missing.code());
    }

    @Test
    void lockVerifyPlanAndDemoCliCommandsWork() throws IOException {
        Path bundle = tempDir.resolve("b");
        Files.createDirectories(bundle);
        Files.writeString(bundle.resolve("SKILL.md"),
                "---\nname: ok-skill\ndescription: clean skill\n---\n", StandardCharsets.UTF_8);
        Path lockFile = tempDir.resolve("skills-lock.json");

        assertEquals(0, exec("lock", bundle.toString(), "--out", lockFile.toString()).code());
        assertEquals(0, exec("verify", bundle.toString(), "--lock", lockFile.toString(), "--strict").code());

        Files.writeString(bundle.resolve("SKILL.md"),
                "---\nname: ok-skill\ndescription: drifted skill\n---\n", StandardCharsets.UTF_8);
        CliOut drift = exec("verify", bundle.toString(), "--lock", lockFile.toString(), "--strict");
        assertEquals(2, drift.code());
        JsonNode driftDoc = StrictJson.readTreeStrict(drift.stdout());
        assertEquals(1, driftDoc.get("summary").get("byRule").get("ASG011").asInt());

        Path cand = tempDir.resolve("cand");
        Files.createDirectories(cand);
        Files.writeString(cand.resolve("SKILL.md"),
                "---\nname: ok-skill\ndescription: upgraded skill\n---\n", StandardCharsets.UTF_8);
        CliOut plan = exec("plan", bundle.toString(), cand.toString());
        assertEquals(0, plan.code());
        JsonNode planDoc = StrictJson.readTreeStrict(plan.stdout());
        assertTrue(planDoc.get("dryRun").asBoolean());
        assertFalse(planDoc.get("targetMutated").asBoolean());
        assertEquals(1, planDoc.get("summary").get("replace").asInt());

        CliOut demo = exec("demo");
        assertEquals(0, demo.code(), () -> "Demo stderr: " + demo.stderr() + " stdout: " + demo.stdout());
        JsonNode demoDoc = StrictJson.readTreeStrict(demo.stdout());
        assertTrue(demoDoc.get("allPassed").asBoolean());
        assertEquals(0, demoDoc.get("benignFalsePositives").asInt());
        assertEquals(0, demoDoc.get("adversarialMissed").asInt());
        assertTrue(demoDoc.get("dryRunPlanVerified").asBoolean());
        assertTrue(demoDoc.get("tempDirCleaned").asBoolean());
    }
}
