package io.github.dddd56656.asg;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.dddd56656.asg.Models.Policy;
import io.github.dddd56656.asg.Models.Suppression;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Loads and validates an optional JSON suppression policy file.
 */
public final class PolicyLoader {

    private static final long MAX_POLICY_BYTES = 1_048_576L;

    private PolicyLoader() {
    }

    public static Policy load(Path policyPath) throws IOException {
        if (!Files.exists(policyPath) || !Files.isRegularFile(policyPath)) {
            throw new IOException("Policy file not found or not a regular file: " + policyPath);
        }
        long size = Files.size(policyPath);
        if (size > MAX_POLICY_BYTES) {
            throw new IOException("Policy file exceeds max allowed size (" + MAX_POLICY_BYTES + " bytes): " + policyPath);
        }
        String raw = Files.readString(policyPath, StandardCharsets.UTF_8);
        JsonNode root = StrictJson.readTreeStrict(raw);
        if (root == null || !root.isObject()) {
            throw new IOException("Policy JSON root must be an object");
        }
        int schemaVersion = root.has("schemaVersion") ? root.get("schemaVersion").asInt(-1) : 1;
        if (schemaVersion != 1) {
            throw new IOException("Unsupported policy schemaVersion: " + schemaVersion + " (expected 1)");
        }
        JsonNode listNode = root.get("suppressions");
        if (listNode == null || !listNode.isArray()) {
            throw new IOException("Policy JSON must contain a 'suppressions' array");
        }
        List<Suppression> suppressions = new ArrayList<>();
        for (int i = 0; i < listNode.size(); i++) {
            JsonNode item = listNode.get(i);
            if (!item.isObject()) {
                throw new IOException("Policy suppression at index " + i + " must be an object");
            }
            String ruleId = textOrNull(item, "ruleId");
            String path = textOrNull(item, "path");
            String reason = textOrNull(item, "reason");
            if (ruleId == null || ruleId.isBlank() || RuleCatalog.byId(ruleId) == null) {
                throw new IOException("Policy suppression at index " + i + " has unknown ruleId: " + ruleId);
            }
            if (reason == null || reason.isBlank()) {
                throw new IOException("Policy suppression at index " + i + " requires a non-blank 'reason'");
            }
            if (path != null && path.isBlank()) {
                path = null;
            }
            suppressions.add(new Suppression(ruleId, path, reason.trim()));
        }
        return new Policy(schemaVersion, List.copyOf(suppressions));
    }

    public static String matchSuppressionReason(Policy policy, Models.Finding finding) {
        if (policy == null || policy.suppressions().isEmpty()) {
            return null;
        }
        String findingPath = finding.location() != null ? PathSafety.normalizeForMatch(finding.location().path()) : "";
        for (Suppression s : policy.suppressions()) {
            if (!s.ruleId().equals(finding.ruleId())) {
                continue;
            }
            if (s.path() == null) {
                return s.reason();
            }
            if (!findingPath.isEmpty() && PathSafety.globMatches(s.path(), findingPath)) {
                return s.reason();
            }
        }
        return null;
    }

    private static String textOrNull(JsonNode node, String field) {
        JsonNode child = node.get(field);
        if (child == null || child.isNull()) {
            return null;
        }
        if (!child.isTextual()) {
            throw new IllegalArgumentException("Expected string for policy field '" + field + "'");
        }
        return child.asText();
    }
}
