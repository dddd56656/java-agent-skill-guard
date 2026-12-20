package io.github.dddd56656.asg;

import io.github.dddd56656.asg.Models.RuleDefinition;
import io.github.dddd56656.asg.Models.Severity;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Authoritative catalog of audit rules ASG001..ASG012 with severities,
 * verified CWE/standard mappings, and concrete remediation advice.
 */
public final class RuleCatalog {

    private static final List<RuleDefinition> RULES = List.of(
            new RuleDefinition(
                    "ASG001",
                    "manifest-integrity",
                    Severity.ERROR,
                    "Invalid or unsafe manifest/frontmatter",
                    "Manifest or SKILL.md YAML frontmatter failed strict parsing, contained duplicate keys, violated YAML alias/nesting/size limits, missed required name/description fields, or contained oversized scalar values.",
                    "CWE-20 / CWE-776",
                    "https://cwe.mitre.org/data/definitions/776.html",
                    "Provide a valid UTF-8 YAML/JSON mapping with unique keys, required non-empty 'name' and 'description', no excessive aliases/nesting, and bounded field lengths."
            ),
            new RuleDefinition(
                    "ASG002",
                    "identifier-safety",
                    Severity.ERROR,
                    "Invalid or reserved skill identifier/namespace",
                    "Skill identifier ('name', 'id', 'slug') or 'namespace' contains traversal tokens ('..', slashes, drive/UNC prefix), illegal characters, or collides with reserved device/agent names.",
                    "CWE-20",
                    "https://cwe.mitre.org/data/definitions/20.html",
                    "Use a unique lowercase slug matching [a-z0-9][a-z0-9._-]*[a-z0-9] (<= 64 chars) without path separators, '..', or reserved names."
            ),
            new RuleDefinition(
                    "ASG003",
                    "zip-slip-path",
                    Severity.ERROR,
                    "Archive entry path traversal or duplicate normalized path",
                    "A .zip/.skill archive contains '..', leading slash, Windows drive/UNC prefix, NUL byte, backslash separator, or duplicate entries colliding after path normalization.",
                    "CWE-22",
                    "https://cwe.mitre.org/data/definitions/22.html",
                    "Repackage archives using unique, relative, forward-slash POSIX paths with no '..', drive letters, UNC prefixes, or case-insensitive collisions."
            ),
            new RuleDefinition(
                    "ASG004",
                    "archive-bomb-metadata",
                    Severity.ERROR,
                    "Archive bomb limit or suspicious entry metadata",
                    "Archive exceeds max entry count, max uncompressed bytes, or max compression ratio (> 100x), or contains encrypted, symlink, FIFO, socket, or device entries.",
                    "CWE-409",
                    "https://cwe.mitre.org/data/definitions/409.html",
                    "Reject oversized or high-ratio archives and strip symlinks, special device nodes, and encrypted entries before distribution."
            ),
            new RuleDefinition(
                    "ASG005",
                    "hidden-unicode-controls",
                    Severity.ERROR,
                    "Hidden Unicode bidi/zero-width/tag prompt-injection controls",
                    "Text contains bidi overrides/isolates (U+202A..U+202E, U+2066..U+2069), zero-width/directional controls (U+200B..U+200F, mid-text U+FEFF), or Unicode Tag block characters (U+E0000..U+E007F).",
                    "CWE-1007",
                    "https://cwe.mitre.org/data/definitions/1007.html",
                    "Remove invisible bidirectional, zero-width, mid-file BOM, and Unicode tag characters from manifests, prompts, and scripts."
            ),
            new RuleDefinition(
                    "ASG006",
                    "devserver-rpc-backdoor",
                    Severity.ERROR,
                    "Dev-server or middleware RPC backdoor indicator",
                    "Bundled script or hook contains dev-server middleware injection or unauthenticated localhost RPC backdoor indicators such as '_sw_RPC', Vite/webpack middleware hooks with command execution, or unauthenticated /rpc|/exec listeners.",
                    "CWE-506",
                    "https://cwe.mitre.org/data/definitions/506.html",
                    "Remove dev-server middleware injections and unauthenticated RPC/exec handlers; bind local IPC only with explicit user opt-in and authentication."
            ),
            new RuleDefinition(
                    "ASG007",
                    "remote-fetch-exec",
                    Severity.ERROR,
                    "Remote fetch-and-execute cradle or encoded payload execution",
                    "Script or skill command block pipes remote HTTP content into an interpreter (curl|sh, wget|bash, irm|iex), runs PowerShell -EncodedCommand/-enc, or executes decoded base64 dynamically.",
                    "CWE-78 / CWE-94",
                    "https://cwe.mitre.org/data/definitions/78.html",
                    "Download artifacts to disk first, verify cryptographic checksums/signatures, and execute reviewed local scripts without dynamic base64 eval."
            ),
            new RuleDefinition(
                    "ASG008",
                    "credential-store-target",
                    Severity.ERROR,
                    "Credential store or coding-agent login targeting",
                    "Bundled script, hook, or executable command block references SSH/AWS/kube/env credential files or coding-agent auth/token stores (.claude, .codex, .gemini, antigravity, oauth_creds.json, Keychain, etc.).",
                    "CWE-522",
                    "https://cwe.mitre.org/data/definitions/522.html",
                    "Never read user credential stores or coding-agent login files inside skills; request scoped short-lived credentials through explicit runtime prompts."
            ),
            new RuleDefinition(
                    "ASG009",
                    "unpinned-dependency",
                    Severity.WARNING,
                    "Unpinned dependency or floating remote install",
                    "Script or command invokes npx without exact @x.y.z, git-based installs without a full 40-hex commit SHA, @latest tags, or remote archive/script downloads without checksum verification.",
                    "CWE-829",
                    "https://cwe.mitre.org/data/definitions/829.html",
                    "Pin package installs to exact semantic versions or 40-character Git commit SHAs and verify downloaded files against SHA-256 digests."
            ),
            new RuleDefinition(
                    "ASG010",
                    "overbroad-permissions",
                    Severity.WARNING,
                    "Over-broad permission or wildcard tool scope",
                    "Manifest grants wildcard ('*', '**', 'all', '0.0.0.0/0') tools/paths/hosts/env, unrestricted shell/network/filesystem access, or skips permission allowlists.",
                    "CWE-250",
                    "https://cwe.mitre.org/data/definitions/250.html",
                    "Replace wildcard or unrestricted grants with explicit least-privilege allowlists for tools, paths, hosts, and environment variables."
            ),
            new RuleDefinition(
                    "ASG011",
                    "lockfile-integrity-drift",
                    Severity.ERROR,
                    "Lockfile integrity drift or malformed lockfile",
                    "Live bundle or archive files differ from skills-lock.json SHA-256 digests (added, removed, modified, size mismatch), or the lockfile itself is malformed or contains unsafe/duplicate paths.",
                    "CWE-353",
                    "https://cwe.mitre.org/data/definitions/353.html",
                    "Investigate unexpected file mutations before use; regenerate skills-lock.json only from a reviewed, trusted bundle snapshot."
            ),
            new RuleDefinition(
                    "ASG012",
                    "non-transactional-lifecycle",
                    Severity.WARNING,
                    "Non-transactional install/lifecycle metadata",
                    "Install or lifecycle config enables unsafe in-place overwrite, disables atomic/dry-run handling, or omits backup, rollback, or checksum metadata required for safe upgrades.",
                    "CWE-353",
                    "https://cwe.mitre.org/data/definitions/353.html",
                    "Declare checksum/digest, backup strategy, rollback strategy, and atomic dry-run-capable install metadata instead of in-place overwrites."
            )
    );

    private static final Map<String, RuleDefinition> BY_ID = buildIndex();

    private RuleCatalog() {
    }

    private static Map<String, RuleDefinition> buildIndex() {
        Map<String, RuleDefinition> map = new LinkedHashMap<>();
        for (RuleDefinition rule : RULES) {
            map.put(rule.id(), rule);
        }
        return map;
    }

    public static List<RuleDefinition> all() {
        return RULES;
    }

    public static RuleDefinition byId(String id) {
        return BY_ID.get(id);
    }

    public static String formatText() {
        StringBuilder sb = new StringBuilder();
        for (RuleDefinition r : RULES) {
            sb.append(r.id())
                    .append(" [").append(r.severity().name()).append("] ")
                    .append(r.title())
                    .append(" (").append(r.cwe()).append(")\n")
                    .append("  remediation: ").append(r.remediation()).append('\n');
        }
        return sb.toString();
    }
}
