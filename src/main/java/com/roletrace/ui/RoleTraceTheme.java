package com.roletrace.ui;

import javax.swing.*;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.LineBorder;
import javax.swing.table.JTableHeader;
import java.awt.*;

/**
 * Clean, high-contrast Pure White enterprise theme for RoleTrace.
 * Designed for crisp readability, WCAG AA contrast, and zero dark-mode leakage
 * regardless of the host Burp Suite theme.
 */
public final class RoleTraceTheme {

    public static final Color BG          = new Color(0xFF, 0xFF, 0xFF); // Pure white canvas
    public static final Color SURFACE     = new Color(0xF8, 0xFA, 0xFC); // Subtle slate-50 surface
    public static final Color SURFACE_ALT = new Color(0xF1, 0xF5, 0xF9); // Hover / header tint
    public static final Color BORDER      = new Color(0xE2, 0xE8, 0xF0); // Crisp 1px hairline
    public static final Color BORDER_STRONG = new Color(0xCB, 0xD5, 0xE1);
    public static final Color TEXT        = new Color(0x0F, 0x17, 0x2A); // Deep slate-900 ink
    public static final Color TEXT_SUB    = new Color(0x47, 0x55, 0x69); // Slate-600 secondary
    public static final Color MUTED       = new Color(0x64, 0x74, 0x8B); // Slate-500 metadata
    public static final Color SELECTION   = new Color(0xEF, 0xF6, 0xFF); // Soft blue-50 row select
    public static final Color SELECTION_TEXT = new Color(0x0F, 0x17, 0x2A);

    public static final Color PRIMARY     = new Color(0x0F, 0x17, 0x2A); // Calm ink-black primary CTA
    public static final Color PRIMARY_HOVER = new Color(0x1E, 0x29, 0x3B);
    public static final Color ACCENT_BLUE = new Color(0x1D, 0x4E, 0xD8);

    // WCAG-accessible severity inks on pure white
    public static final Color SEV_CRITICAL = new Color(0xB9, 0x1C, 0x1C);
    public static final Color SEV_HIGH     = new Color(0xC2, 0x41, 0x0C);
    public static final Color SEV_MEDIUM   = new Color(0xB4, 0x53, 0x09);
    public static final Color SEV_LOW      = new Color(0x0F, 0x76, 0x6E);
    public static final Color SEV_INFO     = new Color(0x1D, 0x4E, 0xD8);
    public static final Color OK_GREEN     = new Color(0x15, 0x80, 0x3D);

    public static final Font FONT_BRAND  = new Font(Font.SANS_SERIF, Font.BOLD, 14);
    public static final Font FONT_TITLE  = new Font(Font.SANS_SERIF, Font.BOLD, 13);
    public static final Font FONT_BOLD   = new Font(Font.SANS_SERIF, Font.BOLD, 12);
    public static final Font FONT_LABEL  = new Font(Font.SANS_SERIF, Font.PLAIN, 12);
    public static final Font FONT_HEADER = new Font(Font.SANS_SERIF, Font.BOLD, 11);
    public static final Font FONT_MONO   = new Font(Font.MONOSPACED, Font.PLAIN, 12);

    private RoleTraceTheme() {}

    public static CompoundBorder cardBorder(int padV, int padH) {
        return new CompoundBorder(
            new LineBorder(BORDER, 1, true),
            new EmptyBorder(padV, padH, padV, padH)
        );
    }

    /** Recursively enforces clean white surfaces and dark ink on nested Swing components. */
    public static void applyWhiteThemeTree(Component root) {
        if (root == null) return;
        if (root instanceof JTable table) {
            table.setBackground(BG);
            table.setForeground(TEXT);
            table.setSelectionBackground(SELECTION);
            table.setSelectionForeground(SELECTION_TEXT);
            table.setGridColor(BORDER);
            table.setShowVerticalLines(false);
            table.setRowHeight(26);
            JTableHeader header = table.getTableHeader();
            if (header != null) {
                header.setBackground(SURFACE);
                header.setForeground(TEXT_SUB);
                header.setFont(FONT_HEADER);
                header.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER));
            }
        } else if (root instanceof JTextArea area) {
            area.setBackground(BG);
            area.setForeground(TEXT);
            area.setCaretColor(TEXT);
            area.setSelectionColor(SELECTION);
            area.setSelectedTextColor(TEXT);
        } else if (root instanceof JTextField tf) {
            tf.setBackground(BG);
            tf.setForeground(TEXT);
            tf.setCaretColor(TEXT);
        } else if (root instanceof JTabbedPane tp) {
            tp.setBackground(SURFACE);
            tp.setForeground(TEXT);
        } else if (root instanceof JScrollPane sp) {
            sp.setBackground(BG);
            if (sp.getViewport() != null) sp.getViewport().setBackground(BG);
        } else if (root instanceof JSplitPane split) {
            split.setBackground(SURFACE);
            split.setBorder(BorderFactory.createEmptyBorder());
        } else if (root instanceof JCheckBox cb) {
            cb.setOpaque(false);
            if (!cb.getForeground().equals(OK_GREEN)) cb.setForeground(TEXT);
        } else if (root instanceof JComboBox<?> combo) {
            combo.setBackground(BG);
            combo.setForeground(TEXT);
        } else if (root instanceof JButton btn) {
            if (!PRIMARY.equals(btn.getBackground()) && !ACCENT_BLUE.equals(btn.getBackground())) {
                btn.setBackground(BG);
                btn.setForeground(TEXT);
            }
        }
        if (root instanceof Container container) {
            for (Component child : container.getComponents()) {
                applyWhiteThemeTree(child);
            }
        }
    }
}
