package com.darkshield.security;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class ScanReport {
    private final List<ScanFinding> findings;

    public ScanReport(List<ScanFinding> findings) {
        this.findings = findings == null
                ? Collections.emptyList()
                : Collections.unmodifiableList(new ArrayList<>(findings));
    }

    public List<ScanFinding> getFindings() {
        return findings;
    }

    public int getScore() {
        return RiskCalculator.score(findings);
    }

    public int getRawPoints() {
        long points = 0;
        for (ScanFinding finding : findings) {
            if (finding != null) points += Math.max(0, finding.points);
        }
        return (int) Math.min(Integer.MAX_VALUE, points);
    }

    public String getStatus() {
        return RiskCalculator.status(findings);
    }

    public int count(ScanFinding.Level level) {
        if (level == null) return 0;
        int total = 0;
        for (ScanFinding finding : findings) {
            if (finding != null && finding.level == level) total++;
        }
        return total;
    }

    public int countRequiringReview() {
        int total = 0;
        for (ScanFinding finding : findings) {
            if (finding != null && finding.level != null
                    && finding.level != ScanFinding.Level.INFO) total++;
        }
        return total;
    }

    public List<PackageSummary> packageSummaries() {
        java.util.Map<String, PackageSummary> byPackage = new java.util.HashMap<>();
        for (ScanFinding finding : findings) {
            if (finding == null || finding.level == null
                    || finding.level == ScanFinding.Level.INFO
                    || finding.packageName == null || finding.packageName.trim().isEmpty()) {
                continue;
            }

            PackageSummary current = byPackage.get(finding.packageName);
            if (current == null) {
                current = new PackageSummary(finding.packageName, finding.level, 1,
                        Math.max(0, finding.points));
            } else {
                current = current.add(finding);
            }
            byPackage.put(finding.packageName, current);
        }

        List<PackageSummary> result = new ArrayList<>(byPackage.values());
        result.sort((left, right) -> {
            int severity = Integer.compare(right.level.ordinal(), left.level.ordinal());
            if (severity != 0) return severity;
            int points = Integer.compare(right.points, left.points);
            if (points != 0) return points;
            int packageOrder = left.packageName.compareToIgnoreCase(right.packageName);
            return packageOrder != 0
                    ? packageOrder
                    : left.packageName.compareTo(right.packageName);
        });
        return Collections.unmodifiableList(result);
    }

    public String packageSummary() {
        List<PackageSummary> summaries = packageSummaries();
        if (summaries.isEmpty()) return "";

        StringBuilder out = new StringBuilder();
        int shown = Math.min(5, summaries.size());
        for (int i = 0; i < shown; i++) {
            if (i > 0) out.append("\n");
            PackageSummary summary = summaries.get(i);
            out.append(summary.level.label)
                    .append(" • ")
                    .append(summary.packageName)
                    .append(" • ")
                    .append(ThreatClassifier.classify(findings, summary.packageName).label)
                    .append(" • ")
                    .append(summary.findings)
                    .append(" achado(s), ")
                    .append(summary.points)
                    .append(" ponto(s)");
        }
        if (summaries.size() > shown) {
            out.append("\n… e mais ").append(summaries.size() - shown).append(" pacote(s)");
        }
        return out.toString();
    }


    public ThreatClassifier.Category classificationForPackage(String packageName) {
        return ThreatClassifier.classify(findings, packageName);
    }

    public String informationalDetails() {
        List<ScanFinding> info = new ArrayList<>();
        for (ScanFinding finding : findings) {
            if (finding != null && finding.level == ScanFinding.Level.INFO) {
                info.add(finding);
            }
        }

        info.sort((left, right) -> {
            String leftPackage = left.packageName == null ? "" : left.packageName;
            String rightPackage = right.packageName == null ? "" : right.packageName;
            int packageOrder = leftPackage.compareToIgnoreCase(rightPackage);
            if (packageOrder != 0) return packageOrder;
            packageOrder = leftPackage.compareTo(rightPackage);
            if (packageOrder != 0) return packageOrder;

            String leftTitle = left.title == null ? "" : left.title;
            String rightTitle = right.title == null ? "" : right.title;
            int titleOrder = leftTitle.compareToIgnoreCase(rightTitle);
            if (titleOrder != 0) return titleOrder;
            titleOrder = leftTitle.compareTo(rightTitle);
            if (titleOrder != 0) return titleOrder;

            String leftDetail = left.detail == null ? "" : left.detail;
            String rightDetail = right.detail == null ? "" : right.detail;
            int detailOrder = leftDetail.compareToIgnoreCase(rightDetail);
            if (detailOrder != 0) return detailOrder;
            detailOrder = leftDetail.compareTo(rightDetail);
            if (detailOrder != 0) return detailOrder;

            String leftAction = left.action == null ? "" : left.action;
            String rightAction = right.action == null ? "" : right.action;
            int actionOrder = leftAction.compareToIgnoreCase(rightAction);
            return actionOrder != 0 ? actionOrder : leftAction.compareTo(rightAction);
        });

        StringBuilder out = new StringBuilder();
        for (ScanFinding finding : info) {
            if (out.length() > 0) out.append("\n\n");
            out.append(finding.line());
        }
        return out.toString();
    }

    /** Highest severity present in the report; INFO when nothing requires review. */
    public ScanFinding.Level highestLevel() {
        ScanFinding.Level highest = ScanFinding.Level.INFO;
        for (ScanFinding finding : findings) {
            if (finding != null && finding.level != null
                    && finding.level.ordinal() > highest.ordinal()) {
                highest = finding.level;
            }
        }
        return highest;
    }

    /**
     * Groups the findings that require review for display: device-wide findings
     * first, then one group per package following {@link #packageSummaries()}.
     *
     * @param only restricts the result to one severity, or null for all of them
     */
    public List<Group> groups(ScanFinding.Level only) {
        java.util.Map<String, List<ScanFinding>> byPackage = new java.util.LinkedHashMap<>();
        byPackage.put(null, new ArrayList<>());
        for (PackageSummary summary : packageSummaries()) {
            byPackage.put(summary.packageName, new ArrayList<>());
        }
        for (ScanFinding finding : reviewFindings()) {
            if (only != null && finding.level != only) continue;
            boolean device = finding.packageName == null || finding.packageName.trim().isEmpty();
            byPackage.get(device ? null : finding.packageName).add(finding);
        }
        List<Group> result = new ArrayList<>();
        for (java.util.Map.Entry<String, List<ScanFinding>> entry : byPackage.entrySet()) {
            if (!entry.getValue().isEmpty()) {
                result.add(new Group(entry.getKey(), entry.getValue()));
            }
        }
        return Collections.unmodifiableList(result);
    }

    /** Findings of one package, or of the device itself when packageName is null. */
    public static final class Group {
        public final String packageName;
        public final List<ScanFinding> findings;

        private Group(String packageName, List<ScanFinding> findings) {
            this.packageName = packageName;
            this.findings = Collections.unmodifiableList(findings);
        }

        /** Findings are ordered by severity, so the first one is the highest. */
        public ScanFinding.Level level() {
            return findings.get(0).level;
        }
    }

    public String details() {
        StringBuilder out = new StringBuilder();
        for (ScanFinding finding : reviewFindings()) {
            if (out.length() > 0) out.append("\n\n");
            out.append(finding.line());
        }
        return out.toString();
    }

    private List<ScanFinding> reviewFindings() {
        List<ScanFinding> review = new ArrayList<>();
        for (ScanFinding finding : findings) {
            if (finding != null && finding.level != null
                    && finding.level != ScanFinding.Level.INFO) {
                review.add(finding);
            }
        }

        review.sort((left, right) -> {
            int severity = Integer.compare(right.level.ordinal(), left.level.ordinal());
            if (severity != 0) return severity;

            int points = Integer.compare(
                    Math.max(0, right.points), Math.max(0, left.points));
            if (points != 0) return points;

            String leftPackage = left.packageName == null ? "" : left.packageName;
            String rightPackage = right.packageName == null ? "" : right.packageName;
            int packageOrder = leftPackage.compareToIgnoreCase(rightPackage);
            if (packageOrder != 0) return packageOrder;
            packageOrder = leftPackage.compareTo(rightPackage);
            if (packageOrder != 0) return packageOrder;

            String leftTitle = left.title == null ? "" : left.title;
            String rightTitle = right.title == null ? "" : right.title;
            int titleOrder = leftTitle.compareToIgnoreCase(rightTitle);
            if (titleOrder != 0) return titleOrder;
            titleOrder = leftTitle.compareTo(rightTitle);
            if (titleOrder != 0) return titleOrder;

            String leftDetail = left.detail == null ? "" : left.detail;
            String rightDetail = right.detail == null ? "" : right.detail;
            int detailOrder = leftDetail.compareToIgnoreCase(rightDetail);
            if (detailOrder != 0) return detailOrder;
            detailOrder = leftDetail.compareTo(rightDetail);
            if (detailOrder != 0) return detailOrder;

            String leftAction = left.action == null ? "" : left.action;
            String rightAction = right.action == null ? "" : right.action;
            int actionOrder = leftAction.compareToIgnoreCase(rightAction);
            return actionOrder != 0 ? actionOrder : leftAction.compareTo(rightAction);
        });

        return review;
    }

    public static final class PackageSummary {
        public final String packageName;
        public final ScanFinding.Level level;
        public final int findings;
        public final int points;

        private PackageSummary(
                String packageName, ScanFinding.Level level, int findings, int points) {
            this.packageName = packageName;
            this.level = level;
            this.findings = findings;
            this.points = points;
        }

        private static int saturatingAdd(int current, int addition) {
            long sum = (long) current + addition;
            return (int) Math.min(Integer.MAX_VALUE, sum);
        }

        private PackageSummary add(ScanFinding finding) {
            ScanFinding.Level higher = finding.level.ordinal() > level.ordinal()
                    ? finding.level : level;
            return new PackageSummary(
                    packageName,
                    higher,
                    findings + 1,
                    saturatingAdd(points, Math.max(0, finding.points)));
        }
    }
}
