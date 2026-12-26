package com.roletrace.ui;

import javax.swing.*;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.LineBorder;
import javax.swing.plaf.basic.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.JTableHeader;
import java.awt.*;
import java.awt.geom.Path2D;

/**
 * Calm, natural soft-daylight enterprise theme for RoleTrace.
 * Installs lightweight pure-Swing UI delegates for tabs, combo boxes, buttons, and scrollbars
 * so Burp Suite's host theme (dark or light) never leaks harsh patches or mismatched chrome.
 */
public final class RoleTraceTheme {

    // Soft stone daylight palette — gentle next to Burp dark chrome, zero blinding glare
    public static final Color BG            = new Color(0xF4, 0xF5, 0xF7); // Outer canvas / splitters
    public static final Color SURFACE       = new Color(0xFF, 0xFF, 0xFF); // Crisp cards / tables / editors
    public static final Color SURFACE_ALT   = new Color(0xEC, 0xEE, 0xF2); // Header / tab bar / table header
    public static final Color BORDER        = new Color(0xDC, 0xE0, 0xE6); // Soft 1px hairline
    public static final Color BORDER_STRONG = new Color(0xC6, 0xCD, 0xD7); // Button / input border
    public static final Color TEXT          = new Color(0x1F, 0x29, 0x37); // Natural charcoal ink
    public static final Color TEXT_SUB      = new Color(0x4B, 0x55, 0x63); // Secondary text
    public static final Color MUTED         = new Color(0x6B, 0x72, 0x80); // Metadata

    public static final Color PRIMARY       = new Color(0x25, 0x63, 0xEB); // Calm natural royal blue
    public static final Color PRIMARY_HOVER = new Color(0x1D, 0x4E, 0xD8);
    public static final Color ACCENT_BLUE   = new Color(0x25, 0x63, 0xEB);
    public static final Color ACCENT_SOFT   = new Color(0xEB, 0xF2, 0xFF); // Soft active pill / selection
    public static final Color ACCENT_BORDER = new Color(0x93, 0xB4, 0xF5);
    public static final Color ACCENT_TEXT   = new Color(0x1D, 0x4E, 0xD8);

    public static final Color SELECTION      = ACCENT_SOFT;
    public static final Color SELECTION_TEXT = new Color(0x1E, 0x29, 0x3B);

    // Balanced WCAG-AA severity inks on crisp white cards
    public static final Color SEV_CRITICAL = new Color(0xB4, 0x23, 0x18);
    public static final Color SEV_HIGH     = new Color(0xB5, 0x47, 0x08);
    public static final Color SEV_MEDIUM   = new Color(0x92, 0x40, 0x0E);
    public static final Color SEV_LOW      = new Color(0x0E, 0x74, 0x90);
    public static final Color SEV_INFO     = new Color(0x1D, 0x4E, 0xD8);
    public static final Color OK_GREEN     = new Color(0x15, 0x7F, 0x3D);

    public static final String BORDER_PROP = "roletrace.borderColor";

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

    /** Recursively applies the cohesive soft-daylight theme and pure-Swing delegates. */
    public static void applyWhiteThemeTree(Component root) {
        if (root == null) return;
        if (root instanceof JTable table) {
            table.setBackground(SURFACE);
            table.setForeground(TEXT);
            table.setSelectionBackground(SELECTION);
            table.setSelectionForeground(SELECTION_TEXT);
            table.setGridColor(new Color(0xEB, 0xEE, 0xF3));
            table.setShowHorizontalLines(true);
            table.setShowVerticalLines(false);
            table.setRowHeight(27);
            table.setIntercellSpacing(new Dimension(0, 1));
            JTableHeader header = table.getTableHeader();
            if (header != null) {
                header.setBackground(SURFACE_ALT);
                header.setForeground(TEXT_SUB);
                header.setFont(FONT_HEADER);
                header.setOpaque(true);
                header.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER));
                header.setDefaultRenderer(new NaturalHeaderRenderer());
            }
        } else if (root instanceof JTextArea area) {
            area.setBackground(SURFACE);
            area.setForeground(TEXT);
            area.setCaretColor(PRIMARY);
            area.setSelectionColor(SELECTION);
            area.setSelectedTextColor(TEXT);
        } else if (root instanceof JTextField tf) {
            tf.setBackground(SURFACE);
            tf.setForeground(TEXT);
            tf.setCaretColor(PRIMARY);
            tf.setSelectionColor(SELECTION);
            tf.setSelectedTextColor(TEXT);
            tf.setBorder(new CompoundBorder(
                new LineBorder(BORDER_STRONG, 1, true),
                new EmptyBorder(3, 8, 3, 8)
            ));
        } else if (root instanceof JTabbedPane tp) {
            tp.setUI(new NaturalTabbedPaneUI());
            tp.setBackground(SURFACE_ALT);
            tp.setForeground(TEXT_SUB);
            tp.setOpaque(true);
            tp.setBorder(BorderFactory.createEmptyBorder());
        } else if (root instanceof JScrollPane sp) {
            sp.setBackground(SURFACE);
            if (sp.getViewport() != null) sp.getViewport().setBackground(SURFACE);
            if (sp.getVerticalScrollBar() != null) sp.getVerticalScrollBar().setUI(new NaturalScrollBarUI());
            if (sp.getHorizontalScrollBar() != null) sp.getHorizontalScrollBar().setUI(new NaturalScrollBarUI());
        } else if (root instanceof JSplitPane split) {
            split.setBackground(BG);
            split.setBorder(BorderFactory.createEmptyBorder());
            split.setDividerSize(5);
            if (split.getUI() instanceof BasicSplitPaneUI bui) {
                BasicSplitPaneDivider div = bui.getDivider();
                if (div != null) {
                    div.setBackground(BG);
                    div.setBorder(BorderFactory.createEmptyBorder());
                }
            }
        } else if (root instanceof JCheckBox cb) {
            cb.setOpaque(false);
            cb.setFocusPainted(false);
            if (!OK_GREEN.equals(cb.getForeground())) cb.setForeground(TEXT);
        } else if (root instanceof JComboBox<?> combo) {
            styleComboBox(combo);
        } else if (root instanceof JButton btn) {
            styleNaturalButton(btn);
        }
        if (root instanceof Container container) {
            for (Component child : container.getComponents()) {
                applyWhiteThemeTree(child);
            }
        }
    }

    private static void styleNaturalButton(JButton btn) {
        if (btn.getUI() instanceof NaturalButtonUI) return;
        if (Boolean.TRUE.equals(btn.getClientProperty("roletrace.skipButtonUI"))) return;
        boolean isPrimary = PRIMARY.equals(btn.getBackground()) || PRIMARY_HOVER.equals(btn.getBackground());
        boolean isActiveSoft = ACCENT_SOFT.equals(btn.getBackground());
        if (!isPrimary && !isActiveSoft) {
            btn.setBackground(SURFACE);
            btn.setForeground(TEXT);
            if (btn.getClientProperty(BORDER_PROP) == null) {
                btn.putClientProperty(BORDER_PROP, BORDER_STRONG);
            }
        } else if (isPrimary) {
            btn.setForeground(Color.WHITE);
            btn.putClientProperty(BORDER_PROP, PRIMARY);
        } else if (btn.getClientProperty(BORDER_PROP) == null) {
            btn.putClientProperty(BORDER_PROP, ACCENT_BORDER);
        }
        btn.setUI(new NaturalButtonUI());
        btn.setOpaque(false);
        btn.setContentAreaFilled(false);
        btn.setFocusPainted(false);
        btn.setRolloverEnabled(true);
        btn.setBorder(new EmptyBorder(4, 11, 4, 11));
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static void styleComboBox(JComboBox<?> combo) {
        combo.setUI(new NaturalComboBoxUI());
        combo.setBackground(SURFACE);
        combo.setForeground(TEXT);
        combo.setFont(FONT_LABEL);
        combo.setFocusable(false);
        combo.setBorder(new LineBorder(BORDER_STRONG, 1, true));
        combo.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> list, Object value, int index,
                                                          boolean isSelected, boolean cellHasFocus) {
                JLabel lbl = (JLabel) super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
                lbl.setFont(FONT_LABEL);
                lbl.setBorder(new EmptyBorder(4, 8, 4, 8));
                if (isSelected && index >= 0) {
                    lbl.setBackground(ACCENT_SOFT);
                    lbl.setForeground(ACCENT_TEXT);
                } else {
                    lbl.setBackground(SURFACE);
                    lbl.setForeground(TEXT);
                }
                return lbl;
            }
        });
    }

    // ---- Custom Pure-Swing Delegates (zero FlatLaf Dark leakage) ----

    private static final class NaturalHeaderRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
                                                      boolean hasFocus, int row, int column) {
            JLabel lbl = (JLabel) super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            lbl.setBackground(SURFACE_ALT);
            lbl.setForeground(TEXT_SUB);
            lbl.setFont(FONT_HEADER);
            lbl.setOpaque(true);
            lbl.setHorizontalAlignment(SwingConstants.LEFT);
            lbl.setBorder(new CompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 1, BORDER),
                new EmptyBorder(6, 10, 6, 10)
            ));
            return lbl;
        }
    }

    private static final class NaturalButtonUI extends BasicButtonUI {
        @Override
        public void paint(Graphics g, JComponent c) {
            AbstractButton b = (AbstractButton) c;
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = b.getWidth();
            int h = b.getHeight();
            Color fill = b.getBackground() != null ? b.getBackground() : SURFACE;
            ButtonModel m = b.getModel();
            if (m.isPressed()) {
                fill = PRIMARY.equals(fill) ? new Color(0x1E, 0x40, 0xAF) : new Color(0xE2, 0xE7, 0xEF);
            } else if (m.isRollover()) {
                if (PRIMARY.equals(fill)) fill = PRIMARY_HOVER;
                else if (ACCENT_SOFT.equals(fill)) fill = new Color(0xDC, 0xE9, 0xFE);
                else fill = new Color(0xF1, 0xF3, 0xF6);
            }
            g2.setColor(fill);
            g2.fillRoundRect(0, 0, w - 1, h - 1, 8, 8);
            Object borderObj = b.getClientProperty(BORDER_PROP);
            Color stroke = borderObj instanceof Color col ? col : BORDER_STRONG;
            g2.setColor(stroke);
            g2.drawRoundRect(0, 0, w - 1, h - 1, 8, 8);
            g2.dispose();
            super.paint(g, c);
        }
    }

    private static final class NaturalTabbedPaneUI extends BasicTabbedPaneUI {
        @Override
        protected void installDefaults() {
            super.installDefaults();
            tabAreaInsets = new Insets(4, 10, 0, 10);
            tabInsets = new Insets(6, 12, 6, 12);
            selectedTabPadInsets = new Insets(0, 0, 0, 0);
            contentBorderInsets = new Insets(1, 0, 0, 0);
            highlight = BORDER;
            lightHighlight = SURFACE_ALT;
            shadow = BORDER;
            darkShadow = BORDER;
            focus = PRIMARY;
        }

        @Override
        protected void paintTabArea(Graphics g, int tabPlacement, int selectedIndex) {
            g.setColor(SURFACE_ALT);
            int tabBarH = calculateTabAreaHeight(tabPlacement, runCount, maxTabHeight);
            g.fillRect(0, 0, tabPane.getWidth(), tabBarH);
            g.setColor(BORDER);
            g.fillRect(0, tabBarH - 1, tabPane.getWidth(), 1);
            super.paintTabArea(g, tabPlacement, selectedIndex);
        }

        @Override
        protected void paintTabBackground(Graphics g, int tabPlacement, int tabIndex,
                                          int x, int y, int w, int h, boolean isSelected) {
            Graphics2D g2 = (Graphics2D) g.create();
            if (isSelected) {
                g2.setColor(SURFACE);
                g2.fillRect(x, y, w, h);
                g2.setColor(PRIMARY);
                g2.fillRect(x, y + h - 2, w, 2);
            } else {
                g2.setColor(SURFACE_ALT);
                g2.fillRect(x, y, w, h - 1);
            }
            g2.dispose();
        }

        @Override
        protected void paintTabBorder(Graphics g, int tabPlacement, int tabIndex,
                                      int x, int y, int w, int h, boolean isSelected) {
            if (isSelected) {
                g.setColor(BORDER);
                g.drawLine(x, y, x, y + h - 1);
                g.drawLine(x + w - 1, y, x + w - 1, y + h - 1);
                g.drawLine(x, y, x + w - 1, y);
            }
        }

        @Override
        protected void paintText(Graphics g, int tabPlacement, Font font, FontMetrics metrics,
                                 int tabIndex, String title, Rectangle textRect, boolean isSelected) {
            g.setFont(isSelected ? FONT_BOLD : FONT_LABEL);
            g.setColor(isSelected ? TEXT : TEXT_SUB);
            g.drawString(title, textRect.x, textRect.y + metrics.getAscent());
        }

        @Override
        protected void paintFocusIndicator(Graphics g, int tabPlacement, Rectangle[] rects, int tabIndex,
                                           Rectangle iconRect, Rectangle textRect, boolean isSelected) {
            // Suppress dotted focus rectangle for clean modern tabs
        }

        @Override
        protected void paintContentBorder(Graphics g, int tabPlacement, int selectedIndex) {
            int y = calculateTabAreaHeight(tabPlacement, runCount, maxTabHeight);
            g.setColor(BORDER);
            g.fillRect(0, y - 1, tabPane.getWidth(), 1);
        }
    }

    private static final class NaturalComboBoxUI extends BasicComboBoxUI {
        @Override
        protected JButton createArrowButton() {
            JButton b = new JButton() {
                @Override
                protected void paintComponent(Graphics g) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g2.setColor(SURFACE);
                    g2.fillRect(0, 0, getWidth(), getHeight());
                    int cx = getWidth() / 2;
                    int cy = getHeight() / 2;
                    Path2D chevron = new Path2D.Double();
                    chevron.moveTo(cx - 4, cy - 2);
                    chevron.lineTo(cx, cy + 2);
                    chevron.lineTo(cx + 4, cy - 2);
                    g2.setColor(TEXT_SUB);
                    g2.setStroke(new BasicStroke(1.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    g2.draw(chevron);
                    g2.dispose();
                }
            };
            b.putClientProperty("roletrace.skipButtonUI", Boolean.TRUE);
            b.setBorder(BorderFactory.createEmptyBorder(0, 4, 0, 6));
            b.setOpaque(false);
            b.setContentAreaFilled(false);
            b.setFocusPainted(false);
            b.setPreferredSize(new Dimension(22, 22));
            return b;
        }

        @Override
        public void paintCurrentValueBackground(Graphics g, Rectangle bounds, boolean hasFocus) {
            g.setColor(SURFACE);
            g.fillRect(bounds.x, bounds.y, bounds.width, bounds.height);
        }

        @Override
        protected ComboPopup createPopup() {
            BasicComboPopup popup = new BasicComboPopup(comboBox);
            popup.setBorder(new LineBorder(BORDER_STRONG, 1));
            popup.getList().setBackground(SURFACE);
            popup.getList().setForeground(TEXT);
            popup.getList().setSelectionBackground(ACCENT_SOFT);
            popup.getList().setSelectionForeground(ACCENT_TEXT);
            return popup;
        }
    }

    private static final class NaturalScrollBarUI extends BasicScrollBarUI {
        @Override
        protected void configureScrollBarColors() {
            thumbColor = new Color(0xC6, 0xCD, 0xD7);
            thumbDarkShadowColor = thumbColor;
            thumbHighlightColor = thumbColor;
            thumbLightShadowColor = thumbColor;
            trackColor = BG;
        }

        @Override
        protected JButton createDecreaseButton(int orientation) { return zeroButton(); }

        @Override
        protected JButton createIncreaseButton(int orientation) { return zeroButton(); }

        private static JButton zeroButton() {
            JButton b = new JButton();
            b.putClientProperty("roletrace.skipButtonUI", Boolean.TRUE);
            b.setPreferredSize(new Dimension(0, 0));
            b.setMinimumSize(new Dimension(0, 0));
            b.setMaximumSize(new Dimension(0, 0));
            return b;
        }

        @Override
        protected void paintTrack(Graphics g, JComponent c, Rectangle r) {
            g.setColor(BG);
            g.fillRect(r.x, r.y, r.width, r.height);
        }

        @Override
        protected void paintThumb(Graphics g, JComponent c, Rectangle r) {
            if (r.isEmpty() || !scrollbar.isEnabled()) return;
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(isThumbRollover() ? new Color(0x9A, 0xA4, 0xB2) : thumbColor);
            g2.fillRoundRect(r.x + 2, r.y + 2, Math.max(4, r.width - 4), Math.max(4, r.height - 4), 6, 6);
            g2.dispose();
        }
    }
}
