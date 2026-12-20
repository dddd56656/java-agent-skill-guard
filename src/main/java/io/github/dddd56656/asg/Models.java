package io.github.dddd56656.asg;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;
import java.util.Map;

/**
 * Immutable data models used across auditing, lockfile verification,
 * transactional dry-run planning, and SARIF/JSON reporting.
 */
public final class Models {

    private Models() {
    }

    public enum Severity {
        ERROR("error"),
        WARNING("warning"),
        NOTE("note");

        private final String sarifLevel;

        Severity(String sarifLevel) {
            this.sarifLevel = sarifLevel;
        }

        public String sarifLevel() {
            return sarifLevel;
        }
    }

    public record RuleDefinition(
            String id,
            String name,
            Severity severity,
            String title,
            String description,
            String cwe,
            String referenceUrl,
            String remediation
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Location(
            String path,
            Integer line,
            Integer column
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Finding(
            String ruleId,
            Severity severity,
            String message,
            Location location,
            String evidence,
            String remediation
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Suppression(
            String ruleId,
            String path,
            String reason
    ) {
    }

    public record Policy(
            int schemaVersion,
            List<Suppression> suppressions
    ) {
        public static Policy empty() {
            return new Policy(1, List.of());
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SuppressedFinding(
            Finding finding,
            String reason
    ) {
    }

    public record AuditSummary(
            int total,
            int error,
            int warning,
            int note,
            int suppressed,
            Map<String, Integer> byRule
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record AuditReport(
            String tool,
            String version,
            String target,
            String targetType,
            int filesScanned,
            long bytesScanned,
            AuditSummary summary,
            List<Finding> findings,
            List<SuppressedFinding> suppressedFindings
    ) {
    }

    public record LockEntry(
            String path,
            long sizeBytes,
            String sha256
    ) {
    }

    public record Lockfile(
            int schemaVersion,
            String algorithm,
            String generatedAt,
            int fileCount,
            List<LockEntry> files
    ) {
    }

    public enum PlanAction {
        ADD("add"),
        REPLACE("replace"),
        REMOVE("remove"),
        UNCHANGED("unchanged");

        private final String label;

        PlanAction(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PlanEntry(
            String path,
            String action,
            String beforeSha256,
            String afterSha256,
            Long beforeSizeBytes,
            Long afterSizeBytes,
            String rollbackAction
    ) {
    }

    public record PlanSummary(
            int add,
            int replace,
            int remove,
            int unchanged,
            boolean mutationsRequired
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record InstallPlan(
            String tool,
            String version,
            boolean dryRun,
            boolean targetMutated,
            String targetDir,
            String candidateDir,
            String lockFile,
            boolean lockVerified,
            List<String> lockIssues,
            PlanSummary summary,
            List<PlanEntry> operations,
            List<String> rollbackSequence
    ) {
    }

    public record DemoScenarioResult(
            String name,
            boolean expectedFinding,
            String expectedRuleId,
            boolean passed,
            List<String> detectedRuleIds,
            String detail
    ) {
    }

    public record DemoResult(
            String tool,
            String version,
            boolean allPassed,
            int benignScenarios,
            int benignFalsePositives,
            int adversarialScenarios,
            int adversarialDetected,
            int adversarialMissed,
            boolean dryRunPlanVerified,
            boolean tempDirCleaned,
            List<DemoScenarioResult> scenarios
    ) {
    }
}
