package com.roletrace.ui;

import com.roletrace.core.model.TokenArtifact;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

public final class TokenRegistryTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {
            "Type", "Fingerprint", "Preview", "Issued State", "Actor", "Uses", "Invalidated"
    };

    private final List<TokenArtifact> tokens = new ArrayList<>();

    public synchronized void setTokens(List<TokenArtifact> newTokens) {
        tokens.clear();
        tokens.addAll(newTokens);
        fireTableDataChanged();
    }

    @Override public int getRowCount() { return tokens.size(); }
    @Override public int getColumnCount() { return COLUMNS.length; }
    @Override public String getColumnName(int column) { return COLUMNS[column]; }

    @Override
    public synchronized Object getValueAt(int rowIndex, int columnIndex) {
        TokenArtifact t = tokens.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> t.type().toString();
            case 1 -> t.fingerprint();
            case 2 -> t.redactedPreview();
            case 3 -> t.issuedInState().toString();
            case 4 -> t.boundActorId();
            case 5 -> t.useCount();
            case 6 -> t.isInvalidated() ? ("yes: " + t.invalidationReason()) : "no";
            default -> "";
        };
    }
}
