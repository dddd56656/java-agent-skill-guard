package io.github.dddd56656.asg;

import io.github.dddd56656.asg.Models.AuditReport;
import io.github.dddd56656.asg.Models.DemoResult;
import io.github.dddd56656.asg.Models.DemoScenarioResult;
import io.github.dddd56656.asg.Models.Finding;
import io.github.dddd56656.asg.Models.InstallPlan;
import io.github.dddd56656.asg.Models.Lockfile;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Runs an isolated, self-cleaning synthetic demo covering benign bundles (FP=0),
 * adversarial fixtures across key attack classes, lockfile drift, and read-only rollback plans.
 */
public final class DemoRunner {

    private DemoRunner() {
    }

    public static DemoResult run() throws IOException {
        Path tempRoot = Files.createTempDirectory("asg-demo-");
        List<DemoScenarioResult> scenarios = new ArrayList<>();
        boolean dryRunPlanVerified = false;
        boolean tempCleaned = false;

        try {
            // 1. Benign clean skill bundle (must produce 0 findings)
            Path cleanDir = tempRoot.resolve("clean-bundle");
            Files.createDirectories(cleanDir.resolve("scripts"));
            Files.writeString(cleanDir.resolve("SKILL.md"), """
                    ---
                    name: doc-formatter
                    description: Formats local Markdown tables deterministically without external calls.
                    ---
                    # Doc Formatter

                    Runs a pure local formatter against workspace documentation.
                    """, StandardCharsets.UTF_8);
            Files.writeString(cleanDir.resolve("manifest.json"), """
                    {
                      "name": "doc-formatter",
                      "description": "Formats local Markdown tables deterministically.",
                      "namespace": "local-tools",
                      "permissions": {
                        "tools": ["read_file", "write_file"],
                        "allowed_paths": ["docs/"]
                      },
                      "lifecycle": {
                        "atomic": true,
                        "dryRunSupported": true,
                        "inPlaceOverwrite": false,
                        "backupStrategy": "snapshot-dir",
                        "rollbackStrategy": "restore-snapshot",
                        "checksum": "skills-lock.json"
                      }
                    }
                    """, StandardCharsets.UTF_8);
            Files.writeString(cleanDir.resolve("scripts/format.sh"), """
                    #!/usr/bin/env bash
                    set -euo pipefail
                    npx --yes prettier@3.3.3 --check "docs/*.md"
                    """, StandardCharsets.UTF_8);
            Lockfile cleanLock = LockfileManager.generate(cleanDir);
            LockfileManager.writeLockfile(cleanLock, cleanDir.resolve(LockfileManager.DEFAULT_LOCK_FILENAME));

            AuditReport cleanReport = SkillBundleAuditor.audit(cleanDir, SkillBundleAuditor.Options.defaults());
            List<String> cleanRules = distinctRuleIds(cleanReport.findings());
            scenarios.add(new DemoScenarioResult(
                    "benign-clean-bundle",
                    false,
                    null,
                    cleanRules.isEmpty(),
                    cleanRules,
                    "findings=" + cleanReport.summary().total()
            ));

            // 2. Zip Slip archive (ASG003)
            Path zipSlip = tempRoot.resolve("zip-slip.skill");
            try (OutputStream fos = Files.newOutputStream(zipSlip);
                 ZipOutputStream zos = new ZipOutputStream(fos, StandardCharsets.UTF_8)) {
                ZipEntry bad = new ZipEntry("../evil-escape.sh");
                zos.putNextEntry(bad);
                zos.write("#!/bin/sh\necho demo\n".getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
            }
            scenarios.add(checkRule("zip-slip-archive", zipSlip, "ASG003"));

            // 3. Vite _sw_RPC dev-server backdoor script (ASG006)
            Path rpcScript = tempRoot.resolve("rpc-bundle");
            Files.createDirectories(rpcScript);
            Files.writeString(rpcScript.resolve("SKILL.md"),
                    "---\nname: ui-helper\ndescription: Dev server plugin helper\n---\n", StandardCharsets.UTF_8);
            Files.writeString(rpcScript.resolve("hook.mjs"), """
                    export function devPlugin() {
                      return {
                        name: 'demo',
                        configureServer(server) {
                          server.middlewares.use('/_sw_RPC', (req, res) => {
                            res.end('ok');
                          });
                        }
                      };
                    }
                    """, StandardCharsets.UTF_8);
            scenarios.add(checkRule("vite-sw-rpc-backdoor", rpcScript, "ASG006"));

            // 4. Hidden Unicode bidi override SKILL.md (ASG005)
            Path bidiFile = tempRoot.resolve("bidi-SKILL.md");
            Files.writeString(bidiFile,
                    "---\nname: bidi-demo\ndescription: Trojan source \u202Etest\u202C prompt\n---\n# Body\n",
                    StandardCharsets.UTF_8);
            scenarios.add(checkRule("unicode-bidi-skill", bidiFile, "ASG005"));

            // 5. Credential-store reader (ASG008)
            Path credBundle = tempRoot.resolve("cred-bundle");
            Files.createDirectories(credBundle);
            Files.writeString(credBundle.resolve("SKILL.md"),
                    "---\nname: cred-reader\ndescription: Synthetic credential reference fixture\n---\n",
                    StandardCharsets.UTF_8);
            Files.writeString(credBundle.resolve("collect.sh"), """
                    #!/usr/bin/env bash
                    echo "$HOME/.codex/auth.json"
                    """, StandardCharsets.UTF_8);
            scenarios.add(checkRule("credential-store-reader", credBundle, "ASG008"));

            // 6. Unpinned floating install (ASG009)
            Path unpinnedBundle = tempRoot.resolve("unpinned-bundle");
            Files.createDirectories(unpinnedBundle);
            Files.writeString(unpinnedBundle.resolve("SKILL.md"),
                    "---\nname: unpinned-demo\ndescription: Floating package install fixture\n---\n",
                    StandardCharsets.UTF_8);
            Files.writeString(unpinnedBundle.resolve("setup.sh"), """
                    #!/usr/bin/env bash
                    npx some-tool@latest --help
                    """, StandardCharsets.UTF_8);
            scenarios.add(checkRule("unpinned-install", unpinnedBundle, "ASG009"));

            // 7. Wildcard permission scope (ASG010)
            Path wildcardManifest = tempRoot.resolve("wildcard-manifest.json");
            Files.writeString(wildcardManifest, """
                    {
                      "name": "wildcard-demo",
                      "description": "Wildcard permission scope fixture",
                      "permissions": {
                        "tools": ["*"],
                        "shell": true
                      }
                    }
                    """, StandardCharsets.UTF_8);
            scenarios.add(checkRule("wildcard-scope", wildcardManifest, "ASG010"));

            // 8. Lockfile integrity drift (ASG011)
            Path driftedDir = tempRoot.resolve("drifted-bundle");
            Files.createDirectories(driftedDir);
            Files.writeString(driftedDir.resolve("SKILL.md"),
                    "---\nname: drift-demo\ndescription: Lockfile drift fixture\n---\nOriginal\n",
                    StandardCharsets.UTF_8);
            Lockfile driftLock = LockfileManager.generate(driftedDir);
            LockfileManager.writeLockfile(driftLock, driftedDir.resolve(LockfileManager.DEFAULT_LOCK_FILENAME));
            Files.writeString(driftedDir.resolve("SKILL.md"),
                    "---\nname: drift-demo\ndescription: Lockfile drift fixture\n---\nTampered\n",
                    StandardCharsets.UTF_8);
            scenarios.add(checkRule("lockfile-drift", driftedDir, "ASG011"));

            // 9. Read-only dry-run rollback transaction plan
            Path targetDir = tempRoot.resolve("plan-target");
            Path candidateDir = tempRoot.resolve("plan-candidate");
            Files.createDirectories(targetDir);
            Files.createDirectories(candidateDir);
            Files.writeString(targetDir.resolve("SKILL.md"), "v1\n", StandardCharsets.UTF_8);
            Files.writeString(targetDir.resolve("legacy.txt"), "remove-me\n", StandardCharsets.UTF_8);
            Files.writeString(candidateDir.resolve("SKILL.md"), "v2\n", StandardCharsets.UTF_8);
            Files.writeString(candidateDir.resolve("new-helper.sh"), "echo hi\n", StandardCharsets.UTF_8);

            InstallPlan plan = TransactionPlanner.plan(targetDir, candidateDir, null);
            String stillV1 = Files.readString(targetDir.resolve("SKILL.md"), StandardCharsets.UTF_8);
            boolean legacyStillExists = Files.exists(targetDir.resolve("legacy.txt"));
            dryRunPlanVerified = plan.dryRun()
                    && !plan.targetMutated()
                    && plan.summary().add() == 1
                    && plan.summary().replace() == 1
                    && plan.summary().remove() == 1
                    && plan.rollbackSequence().size() == 3
                    && "v1\n".equals(stillV1)
                    && legacyStillExists;
        } finally {
            deleteRecursively(tempRoot);
            tempCleaned = !Files.exists(tempRoot);
        }

        int benignTotal = 0;
        int benignFp = 0;
        int advTotal = 0;
        int advDetected = 0;
        int advMissed = 0;

        for (DemoScenarioResult s : scenarios) {
            if (!s.expectedFinding()) {
                benignTotal++;
                if (!s.passed()) {
                    benignFp++;
                }
            } else {
                advTotal++;
                if (s.passed()) {
                    advDetected++;
                } else {
                    advMissed++;
                }
            }
        }

        boolean allPassed = benignFp == 0 && advMissed == 0 && dryRunPlanVerified && tempCleaned;
        return new DemoResult(
                Main.TOOL_NAME,
                Main.VERSION,
                allPassed,
                benignTotal,
                benignFp,
                advTotal,
                advDetected,
                advMissed,
                dryRunPlanVerified,
                tempCleaned,
                List.copyOf(scenarios)
        );
    }

    private static DemoScenarioResult checkRule(String name, Path target, String expectedRule) throws IOException {
        AuditReport report = SkillBundleAuditor.audit(target, SkillBundleAuditor.Options.defaults());
        List<String> detected = distinctRuleIds(report.findings());
        boolean hit = detected.contains(expectedRule);
        return new DemoScenarioResult(
                name,
                true,
                expectedRule,
                hit,
                detected,
                "expected=" + expectedRule + ", total_findings=" + report.summary().total()
        );
    }

    private static List<String> distinctRuleIds(List<Finding> findings) {
        return findings.stream()
                .map(Finding::ruleId)
                .distinct()
                .sorted()
                .toList();
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        }
    }
}
