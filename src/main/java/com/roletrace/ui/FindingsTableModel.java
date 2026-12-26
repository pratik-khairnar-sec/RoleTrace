package com.roletrace.ui;

import com.roletrace.core.model.Finding;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

public final class FindingsTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {
            "Target Domain / Host", "Method", "Endpoint / Path", "Status", "Severity", "CVSS", "Confidence", "Vulnerability Title", "Actor", "CWE"
    };

    private final List<Finding> findings = new ArrayList<>();

    public synchronized void setFindings(List<Finding> newFindings) {
        findings.clear();
        findings.addAll(newFindings);
        fireTableDataChanged();
    }

    public synchronized Finding findingAt(int row) {
        if (row >= 0 && row < findings.size()) {
            return findings.get(row);
        }
        return null;
    }

    public synchronized List<Finding> getAllFindings() {
        return new ArrayList<>(findings);
    }

    @Override public int getRowCount() { return findings.size(); }
    @Override public int getColumnCount() { return COLUMNS.length; }
    @Override public String getColumnName(int column) { return COLUMNS[column]; }

    @Override
    public synchronized Object getValueAt(int rowIndex, int columnIndex) {
        if (rowIndex < 0 || rowIndex >= findings.size()) return "";
        Finding f = findings.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> f.targetHost();
            case 1 -> f.primaryMethod();
            case 2 -> f.primaryPath();
            case 3 -> f.primaryStatusCode();
            case 4 -> f.severity().toString();
            case 5 -> String.format(java.util.Locale.US, "%.1f", f.cvssScore());
            case 6 -> f.confidence().toString();
            case 7 -> f.title();
            case 8 -> f.actorId();
            case 9 -> f.cwe();
            default -> "";
        };
    }
}
