package com.roletrace.ui;

import com.roletrace.analyzer.FileFinding;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/**
 * Table model for displaying hidden code/file vulnerabilities found by FileAnalyzerEngine.
 */
public final class FileFindingsTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {
            "Target Domain / Host", "Risk", "Confidence", "Bug Class", "Leaked Secret / Credential", "Source File / Path", "Line", "Vulnerability Title", "Snippet Preview"
    };

    private final List<FileFinding> findings = new ArrayList<>();

    public synchronized void setFindings(List<FileFinding> newFindings) {
        findings.clear();
        findings.addAll(newFindings);
        fireTableDataChanged();
    }

    public synchronized void addFinding(FileFinding f) {
        findings.add(0, f);
        fireTableDataChanged();
    }

    public synchronized FileFinding findingAt(int row) {
        if (row >= 0 && row < findings.size()) {
            return findings.get(row);
        }
        return null;
    }

    public synchronized List<FileFinding> getAllFindings() {
        return new ArrayList<>(findings);
    }

    public synchronized int getCount() {
        return findings.size();
    }

    @Override public int getRowCount() { return findings.size(); }
    @Override public int getColumnCount() { return COLUMNS.length; }
    @Override public String getColumnName(int column) { return COLUMNS[column]; }

    @Override
    public synchronized Object getValueAt(int rowIndex, int columnIndex) {
        if (rowIndex < 0 || rowIndex >= findings.size()) return "";
        FileFinding f = findings.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> f.targetHost();
            case 1 -> f.severity().toString();
            case 2 -> f.confidence();
            case 3 -> f.bugClass();
            case 4 -> (f.extractedSecret() != null && !f.extractedSecret().isBlank()) ? f.extractedSecret() : "—";
            case 5 -> f.filePath();
            case 6 -> f.lineNumber() > 0 ? String.valueOf(f.lineNumber()) : "—";
            case 7 -> f.title();
            case 8 -> f.matchedSnippet();
            default -> "";
        };
    }
}
