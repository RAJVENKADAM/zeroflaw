package com.amux.zeroflaw.report.pdf;

import com.amux.zeroflaw.model.FindingDetail;
import com.amux.zeroflaw.model.ScanRecord;
import com.amux.zeroflaw.model.VulnerabilityReport;
import com.lowagie.text.*;
import com.lowagie.text.pdf.PdfPCell;
import com.lowagie.text.pdf.PdfPTable;
import com.lowagie.text.pdf.PdfWriter;
import org.springframework.stereotype.Service;

import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

@Service
public class PdfReportService {
    private static final Color OBSIDIAN = new Color(9, 9, 11);
    private static final Color CHARCOAL = new Color(20, 20, 22);
    private static final Color SIGNAL_BLUE = new Color(29, 78, 216);
    private static final Color WHITE = Color.WHITE;
    private static final Color SAFE = new Color(16, 185, 129);
    private static final Color FLAW = new Color(239, 68, 68);

    public byte[] generate(String scanId,
                           ScanRecord record,
                           VulnerabilityReport report) {
        return generate(scanId, record, report,
                "Zero-Retention Audit: Source code was analyzed in volatile memory and never persisted.",
                false);
    }

    public byte[] generateCli(String scanId,
                              ScanRecord record,
                              VulnerabilityReport report) {
        return generate(scanId, record, report,
                "Local CLI Audit: Source code and snippets remain local; only anonymized finding metadata may be synced.",
                true);
    }

    private byte[] generate(String scanId, ScanRecord record, VulnerabilityReport report,
                            String retentionNote, boolean cliReport) {
        try {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            Document document = new Document(PageSize.A4, 36, 36, 36, 36);
            PdfWriter.getInstance(document, output);
            document.open();

            PdfPTable header = new PdfPTable(1);
            header.setWidthPercentage(100);
            PdfPCell brand = new PdfPCell();
            brand.setBackgroundColor(SIGNAL_BLUE);
            brand.setBorderColor(SIGNAL_BLUE);
            brand.setPadding(14);
            brand.addElement(new Phrase("ZeroFlaw by AMUX",
                    new Font(Font.HELVETICA, 20, Font.BOLD, WHITE)));
            brand.addElement(new Phrase("Security Verification Certificate",
                    new Font(Font.HELVETICA, 11, Font.BOLD, WHITE)));
            header.addCell(brand);
            document.add(header);

            document.add(Chunk.NEWLINE);
            PdfPTable metadata = new PdfPTable(2);
            metadata.setWidthPercentage(100);
            metadata.setWidths(new float[]{1, 1});
            boolean vulnerable = record.status() == ScanRecord.Status.VULNERABLE;
            addMeta(metadata, "REPORT ID", scanId);
            addMeta(metadata, "LANGUAGE", record.language());
            if (record.repoFullName() != null) {
                addMeta(metadata, "REPOSITORY", record.repoFullName());
                addMeta(metadata, "FILES SCANNED", Integer.toString(record.filesScanned()));
            }
            addMeta(metadata, "GENERATED AT (UTC)",
                    DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'")
                            .withZone(ZoneOffset.UTC)
                            .format(record.createdAt()));
            if (cliReport) {
                addMeta(metadata, "BRANCH", record.repoBranch() == null ? "unknown" : record.repoBranch());
                addMeta(metadata, "SECURITY SCORE",
                        record.securityScore() + "/100 (" + grade(record.securityScore()) + ")");
            }
            addMeta(metadata, "VERIFICATION STATUS",
                    vulnerable ? "VULNERABLE - ACTION REQUIRED" : "SAFE - VERIFIED");

            document.add(metadata);

            document.add(Chunk.NEWLINE);
            Font sectionFont = new Font(Font.HELVETICA, 13, Font.BOLD, OBSIDIAN);
            document.add(new Paragraph("Executive Summary", sectionFont));
            String summary = report == null
                    ? (vulnerable
                            ? "Verified SQL injection findings require remediation."
                            : "No SQL injection vulnerabilities were detected.")
                    : report.executiveSummary();
            document.add(new Paragraph(summary,
                    new Font(Font.HELVETICA, 10, Font.NORMAL, OBSIDIAN)));
            if (cliReport) addCliSeveritySummary(document, report, sectionFont);

            String status = vulnerable ? "VULNERABLE" : "SAFE";
            String generatedAt = record.createdAt().toString();
            String verificationHash = verificationHash(
                    scanId, status, record.language(),
                    record.vulnerabilityCount(), generatedAt);

            document.add(Chunk.NEWLINE);
            PdfPTable integrity = new PdfPTable(1);
            PdfPCell integrityCell = new PdfPCell();
            integrityCell.setBackgroundColor(vulnerable ? FLAW : SAFE);
            integrityCell.setBorderColor(integrityCell.getBackgroundColor());
            integrityCell.setPadding(10);
            integrityCell.addElement(new Phrase("SHA-256 VERIFICATION HASH",
                    new Font(Font.COURIER, 9, Font.BOLD, WHITE)));
            integrityCell.addElement(new Phrase(verificationHash,
                    new Font(Font.COURIER, 8, Font.NORMAL, WHITE)));
            integrity.addCell(integrityCell);
            document.add(integrity);

            document.add(Chunk.NEWLINE);
            document.add(new Paragraph("Detailed Findings", sectionFont));
            if (record.repoFullName() != null && !record.vulnerableFiles().isEmpty()) {
                document.add(new Paragraph("Affected Repository Files",
                        new Font(Font.HELVETICA, 10, Font.BOLD, FLAW)));
                for (String filePath : record.vulnerableFiles()) {
                    document.add(new Paragraph(filePath,
                            new Font(Font.COURIER, 8, Font.NORMAL, FLAW)));
                }
                document.add(Chunk.NEWLINE);
            }
            List<FindingDetail> findings = report == null
                    ? List.<FindingDetail>of()
                    : report.findings();
            if (findings.isEmpty()) {
                document.add(new Paragraph("No verified findings.",
                        new Font(Font.COURIER, 9, Font.NORMAL, SAFE)));
            } else {
                for (FindingDetail finding : findings) {
                    PdfPTable findingTable = new PdfPTable(1);
                    findingTable.setWidthPercentage(100);
                    PdfPCell findingCell = new PdfPCell();
                    findingCell.setBorderColor(new Color(39, 39, 42));
                    findingCell.setPadding(8);
                    findingCell.addElement(new Paragraph(
                            (finding.filePath() == null ? "" : finding.filePath() + "  |  ")
                                    + "Line " + finding.line() + "  |  Sink: " + finding.sink(),
                            new Font(Font.COURIER, 9, Font.BOLD, FLAW)));
                    findingCell.addElement(new Paragraph(
                            "Why It Is Unsafe:\n" + finding.whyItIsUnsafe(),
                            new Font(Font.COURIER, 9, Font.NORMAL, OBSIDIAN)));
                    findingCell.addElement(new Paragraph(
                            "Exploit Vector:\n" + finding.exploitExample(),
                            new Font(Font.COURIER, 9, Font.NORMAL, FLAW)));
                    findingCell.addElement(new Paragraph(
                            (cliReport ? "Recommended Parameterized Fix:\n"
                                    : "Verified Parameterized Fix:\n") + finding.secureCodeFix(),
                            new Font(Font.COURIER, 9, Font.NORMAL, new Color(8, 145, 178))));
                    findingTable.addCell(findingCell);
                    document.add(findingTable);
                    document.add(Chunk.NEWLINE);
                }
            }

            Font footerFont = new Font(Font.HELVETICA, 8, Font.ITALIC, new Color(113, 113, 122));
            Paragraph footer = new Paragraph(
                    retentionNote,
                    footerFont);
            footer.setAlignment(Element.ALIGN_CENTER);
            footer.setSpacingBefore(12);
            document.add(footer);
            document.close();
            return output.toByteArray();
        } catch (DocumentException exception) {
            throw new IllegalStateException("Unable to generate PDF certificate");
        }
    }

    public String verificationHash(String scanId,
                                    String status,
                                    String language,
                                    int findingCount,
                                    String generatedAt) {
        return sha256(scanId + status + language + findingCount + generatedAt);
    }

    private void addMeta(PdfPTable table, String label, String value) {
        PdfPCell cell = new PdfPCell();
        cell.setBackgroundColor(CHARCOAL);
        cell.setBorderColor(new Color(39, 39, 42));
        cell.setPadding(9);
        cell.addElement(new Phrase(label,
                new Font(Font.HELVETICA, 7, Font.BOLD, new Color(161, 161, 170))));
        cell.addElement(new Phrase(value,
                new Font(Font.COURIER, 9, Font.BOLD, WHITE)));
        table.addCell(cell);
    }

    private void addCliSeveritySummary(Document document, VulnerabilityReport report,
                                       Font sectionFont) throws DocumentException {
        document.add(new Paragraph("Severity Summary", sectionFont));
        Map<String, Long> counts = report == null ? Map.of()
                : report.findings().stream().collect(Collectors.groupingBy(
                        FindingDetail::severity, TreeMap::new, Collectors.counting()));
        PdfPTable summary = new PdfPTable(2);
        summary.setWidthPercentage(100);
        summary.addCell("Severity");
        summary.addCell("Findings");
        if (counts.isEmpty()) {
            summary.addCell("None");
            summary.addCell("0");
        } else {
            counts.forEach((severity, count) -> {
                summary.addCell(severity);
                summary.addCell(Long.toString(count));
            });
        }
        document.add(summary);
        document.add(Chunk.NEWLINE);
    }

    private static String grade(int score) {
        if (score >= 90) return "A";
        if (score >= 80) return "B";
        if (score >= 70) return "C";
        if (score >= 60) return "D";
        return "F";
    }

    private java.util.List<PdfPCell> metadataCells(PdfPTable table) {
        java.util.List<PdfPCell> cells = new java.util.ArrayList<>();
        for (com.lowagie.text.pdf.PdfPRow row : table.getRows()) {
            for (PdfPCell cell : row.getCells()) {
                if (cell != null) {
                    cells.add(cell);
                }
            }
        }
        return cells;
    }

    private static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException("SHA-256 unavailable");
        }
    }
}
