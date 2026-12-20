package io.github.dddd56656.asg;

import io.github.dddd56656.asg.Models.AuditReport;
import io.github.dddd56656.asg.Models.Finding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ArchiveAndYamlSecurityTest {

    @TempDir
    Path tempDir;

    private List<String> ruleIds(AuditReport report) {
        return report.findings().stream().map(Finding::ruleId).distinct().sorted().toList();
    }

    @Test
    void detectsZipSlipTraversalBackslashAndDuplicatePaths() throws IOException {
        Path archive = tempDir.resolve("slip.skill");
        try (OutputStream fos = Files.newOutputStream(archive);
             ZipOutputStream zos = new ZipOutputStream(fos, StandardCharsets.UTF_8)) {
            writeEntry(zos, "../escape.sh", "echo 1\n");
            writeEntry(zos, "sub\\backslash.txt", "hello\n");
            writeEntry(zos, "/abs/path.txt", "abs\n");
            writeEntry(zos, "C:/win/drive.txt", "drv\n");
            writeEntry(zos, "docs/Guide.md", "one\n");
            writeEntry(zos, "docs/guide.md", "two\n");
        }

        AuditReport report = SkillBundleAuditor.audit(archive, SkillBundleAuditor.Options.defaults());
        long asg003Count = report.findings().stream().filter(f -> "ASG003".equals(f.ruleId())).count();
        assertTrue(asg003Count >= 5, "Expected >= 5 ASG003 findings, got " + asg003Count + ": " + report.findings());
    }

    @Test
    void detectsCompressionRatioBombAndEntryAndByteLimits() throws IOException {
        // High compression ratio bomb (> 100x)
        Path ratioBomb = tempDir.resolve("ratio.zip");
        try (OutputStream fos = Files.newOutputStream(ratioBomb);
             ZipOutputStream zos = new ZipOutputStream(fos, StandardCharsets.UTF_8)) {
            byte[] zeros = new byte[200_000];
            ZipEntry entry = new ZipEntry("payload.txt");
            zos.putNextEntry(entry);
            zos.write(zeros);
            zos.closeEntry();
        }
        AuditReport ratioReport = SkillBundleAuditor.audit(ratioBomb, SkillBundleAuditor.Options.defaults());
        assertTrue(ruleIds(ratioReport).contains("ASG004"), "Expected ratio bomb ASG004: " + ratioReport.findings());

        // Entry count limit
        Path many = tempDir.resolve("many.zip");
        try (OutputStream fos = Files.newOutputStream(many);
             ZipOutputStream zos = new ZipOutputStream(fos, StandardCharsets.UTF_8)) {
            for (int i = 0; i < 6; i++) {
                writeEntry(zos, "f" + i + ".txt", "hi");
            }
        }
        AuditReport countReport = SkillBundleAuditor.audit(many,
                new SkillBundleAuditor.Options(3, 1024 * 1024, Models.Policy.empty()));
        assertTrue(ruleIds(countReport).contains("ASG004"));

        // Max bytes limit
        Path big = tempDir.resolve("big.zip");
        try (OutputStream fos = Files.newOutputStream(big);
             ZipOutputStream zos = new ZipOutputStream(fos, StandardCharsets.UTF_8)) {
            writeEntry(zos, "a.txt", "a".repeat(2048));
        }
        AuditReport byteReport = SkillBundleAuditor.audit(big,
                new SkillBundleAuditor.Options(10, 512, Models.Policy.empty()));
        assertTrue(ruleIds(byteReport).contains("ASG004"));
    }

    @Test
    void detectsUnixSymlinkInArchiveCentralDirectory() throws IOException {
        Path symlinkZip = tempDir.resolve("symlink.zip");
        byte[] name = "link.sh".getBytes(StandardCharsets.UTF_8);
        byte[] data = "/etc/passwd".getBytes(StandardCharsets.UTF_8);
        CRC32 crc = new CRC32();
        crc.update(data);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // Local file header (STORE)
        writeIntLE(out, 0x04034b50);
        writeShortLE(out, 20); // version needed
        writeShortLE(out, 0);  // flags
        writeShortLE(out, 0);  // method = STORE
        writeShortLE(out, 0);  // time
        writeShortLE(out, 0);  // date
        writeIntLE(out, (int) crc.getValue());
        writeIntLE(out, data.length);
        writeIntLE(out, data.length);
        writeShortLE(out, name.length);
        writeShortLE(out, 0);  // extra len
        out.write(name);
        out.write(data);

        int cdOffset = out.size();
        // Central directory header with UNIX OS (3) and S_IFLNK (0xA1FF0000)
        writeIntLE(out, 0x02014b50);
        writeShortLE(out, (3 << 8) | 20); // version made by: UNIX
        writeShortLE(out, 20); // version needed
        writeShortLE(out, 0);  // flags
        writeShortLE(out, 0);  // method
        writeShortLE(out, 0);  // time
        writeShortLE(out, 0);  // date
        writeIntLE(out, (int) crc.getValue());
        writeIntLE(out, data.length);
        writeIntLE(out, data.length);
        writeShortLE(out, name.length);
        writeShortLE(out, 0);  // extra
        writeShortLE(out, 0);  // comment
        writeShortLE(out, 0);  // disk start
        writeShortLE(out, 0);  // internal attrs
        writeIntLE(out, 0xA1FF0000); // S_IFLNK | 0777
        writeIntLE(out, 0);  // local header offset
        out.write(name);

        int cdSize = out.size() - cdOffset;
        // End of central directory
        writeIntLE(out, 0x06054b50);
        writeShortLE(out, 0);
        writeShortLE(out, 0);
        writeShortLE(out, 1);
        writeShortLE(out, 1);
        writeIntLE(out, cdSize);
        writeIntLE(out, cdOffset);
        writeShortLE(out, 0);

        Files.write(symlinkZip, out.toByteArray());
        AuditReport report = SkillBundleAuditor.audit(symlinkZip, SkillBundleAuditor.Options.defaults());
        assertTrue(report.findings().stream()
                .anyMatch(f -> "ASG004".equals(f.ruleId()) && "mode=S_IFLNK".equals(f.evidence())),
                () -> "Expected symlink ASG004, got: " + report.findings());
    }

    @Test
    void rejectsYamlDuplicateKeysAliasBombAndDeepNesting() throws IOException {
        Path dupYaml = tempDir.resolve("dup.yaml");
        Files.writeString(dupYaml, "name: one\nname: two\ndescription: dup\n", StandardCharsets.UTF_8);
        assertTrue(ruleIds(SkillBundleAuditor.audit(dupYaml, SkillBundleAuditor.Options.defaults())).contains("ASG001"));

        // Billion-laughs style alias expansion bomb
        Path aliasBomb = tempDir.resolve("alias.yaml");
        Files.writeString(aliasBomb, """
                name: alias-test
                description: test
                a: &a ["x", "x", "x", "x"]
                b: &b [*a, *a, *a, *a]
                c: &c [*b, *b, *b, *b]
                d: &d [*c, *c, *c, *c]
                e: &e [*d, *d, *d, *d]
                """, StandardCharsets.UTF_8);
        assertTrue(ruleIds(SkillBundleAuditor.audit(aliasBomb, SkillBundleAuditor.Options.defaults())).contains("ASG001"));

        // Excessive nesting depth (> 16)
        Path deep = tempDir.resolve("deep.yaml");
        StringBuilder sb = new StringBuilder("name: deep\ndescription: test\nroot: ");
        sb.append("[".repeat(25)).append("1").append("]".repeat(25)).append('\n');
        Files.writeString(deep, sb.toString(), StandardCharsets.UTF_8);
        assertTrue(ruleIds(SkillBundleAuditor.audit(deep, SkillBundleAuditor.Options.defaults())).contains("ASG001"));
    }

    @Test
    void rejectsOversizedNonArchiveInput() throws IOException {
        Path big = tempDir.resolve("oversized.json");
        Files.writeString(big, "{\"name\":\"a\",\"description\":\"" + "x".repeat(2000) + "\"}", StandardCharsets.UTF_8);
        assertThrows(SkillBundleAuditor.OversizedInputException.class,
                () -> SkillBundleAuditor.audit(big, new SkillBundleAuditor.Options(10, 500, Models.Policy.empty())));
    }

    @Test
    void auditsCleanArchiveWithMatchingLockfile() throws IOException {
        Path zip = tempDir.resolve("clean.skill");
        String skillMd = "---\nname: zip-clean\ndescription: Clean archive skill\n---\n";
        byte[] skillBytes = skillMd.getBytes(StandardCharsets.UTF_8);
        String hash = LockfileManager.sha256Bytes(skillBytes);
        Models.Lockfile lf = new Models.Lockfile(1, "sha256", "2026-12-19T00:00:00Z", 1,
                List.of(new Models.LockEntry("SKILL.md", skillBytes.length, hash)));
        String lockJson = StrictJson.writePretty(lf);

        try (OutputStream fos = Files.newOutputStream(zip);
             ZipOutputStream zos = new ZipOutputStream(fos, StandardCharsets.UTF_8)) {
            writeEntry(zos, "SKILL.md", skillMd);
            writeEntry(zos, "skills-lock.json", lockJson);
        }

        AuditReport rep = SkillBundleAuditor.audit(zip, SkillBundleAuditor.Options.defaults());
        assertEquals(0, rep.summary().total(), () -> "Unexpected findings: " + rep.findings());
    }

    private static void writeEntry(ZipOutputStream zos, String name, String content) throws IOException {
        ZipEntry e = new ZipEntry(name);
        zos.putNextEntry(e);
        zos.write(content.getBytes(StandardCharsets.UTF_8));
        zos.closeEntry();
    }

    private static void writeShortLE(ByteArrayOutputStream out, int val) {
        byte[] b = new byte[2];
        ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).putShort((short) val);
        out.writeBytes(b);
    }

    private static void writeIntLE(ByteArrayOutputStream out, int val) {
        byte[] b = new byte[4];
        ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).putInt(val);
        out.writeBytes(b);
    }
}
