package io.github.dddd56656.asg;

import io.github.dddd56656.asg.Models.AuditReport;
import io.github.dddd56656.asg.Models.Finding;
import io.github.dddd56656.asg.Models.Location;
import io.github.dddd56656.asg.Models.RuleDefinition;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Serializes audit reports as OASIS SARIF v2.1.0 documents.
 */
public final class SarifWriter {

    public static final String SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
    public static final String SARIF_VERSION = "2.1.0";
    public static final String INFORMATION_URI = "https://github.com/dddd56656/java-agent-skill-guard";

    private SarifWriter() {
    }

    public static String toSarifJson(AuditReport report) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("$schema", SARIF_SCHEMA);
        root.put("version", SARIF_VERSION);

        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", report.tool());
        driver.put("version", report.version());
        driver.put("informationUri", INFORMATION_URI);
        driver.put("rules", buildRules());

        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("driver", driver);

        Map<String, Object> invocationProps = new LinkedHashMap<>();
        invocationProps.put("filesScanned", report.filesScanned());
        invocationProps.put("bytesScanned", report.bytesScanned());
        invocationProps.put("suppressedCount", report.summary().suppressed());
        invocationProps.put("targetType", report.targetType());

        Map<String, Object> invocation = new LinkedHashMap<>();
        invocation.put("executionSuccessful", true);
        invocation.put("properties", invocationProps);

        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", tool);
        run.put("invocations", List.of(invocation));
        run.put("results", buildResults(report.findings()));

        root.put("runs", List.of(run));
        return StrictJson.writePretty(root);
    }

    private static List<Map<String, Object>> buildRules() {
        List<Map<String, Object>> rules = new ArrayList<>();
        for (RuleDefinition r : RuleCatalog.all()) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("id", r.id());
            entry.put("name", r.name());
            entry.put("shortDescription", Map.of("text", r.title()));
            entry.put("fullDescription", Map.of("text", r.description()));
            entry.put("helpUri", r.referenceUrl());
            entry.put("help", Map.of("text", r.remediation()));
            entry.put("defaultConfiguration", Map.of("level", r.severity().sarifLevel()));
            entry.put("properties", Map.of("cwe", r.cwe()));
            rules.add(entry);
        }
        return rules;
    }

    private static List<Map<String, Object>> buildResults(List<Finding> findings) {
        List<Map<String, Object>> results = new ArrayList<>();
        for (Finding f : findings) {
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("ruleId", f.ruleId());
            result.put("level", f.severity().sarifLevel());
            result.put("message", Map.of("text", f.message()));

            Location loc = f.location();
            if (loc != null && loc.path() != null && !loc.path().isBlank()) {
                Map<String, Object> physical = new LinkedHashMap<>();
                physical.put("artifactLocation", Map.of("uri", PathSafety.normalizeForMatch(loc.path())));
                if (loc.line() != null && loc.line() >= 1) {
                    Map<String, Object> region = new LinkedHashMap<>();
                    region.put("startLine", loc.line());
                    if (loc.column() != null && loc.column() >= 1) {
                        region.put("startColumn", loc.column());
                    }
                    physical.put("region", region);
                }
                result.put("locations", List.of(Map.of("physicalLocation", physical)));
            }

            if (f.evidence() != null && !f.evidence().isBlank()) {
                result.put("properties", Map.of("evidence", f.evidence()));
            }
            results.add(result);
        }
        return results;
    }
}
