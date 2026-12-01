public class L1Cob04 {

    /**
     * Working-storage layout.
     *
     * Offsets (display / zoned-decimal, 1 byte per digit):
     *   0  WS-IDX            PIC 9(2)          -> 2 bytes
     *   2  WS-VAL            PIC S9(6)V99      -> 8 bytes (6 int + 2 frac, trailing overpunch)
     *  10  WS-FMT-FLOAT      PIC $$,$$$,$$9.99- -> 15 bytes (edited, display only)
     *  25  WS-FMT-CR         PIC Z(5)9.99CR    -> 12 bytes (edited, display only)
     *  37  WS-CASES          (7 x S9(6)V99)    -> 56 bytes
     *      WS-CASE-VAL REDEFINES WS-CASES at offset 37, OCCURS 7
     */
    private static final int OFF_IDX        = 0;
    private static final int OFF_VAL        = 2;
    private static final int OFF_FMT_FLOAT  = 10;
    private static final int OFF_FMT_CR     = 25;
    private static final int OFF_CASES      = 37;
    private static final int CASE_ELEM_SIZE = 8;
    private static final int CASE_COUNT     = 7;
    private static final int TOTAL_SIZE     = OFF_CASES + CASE_COUNT * CASE_ELEM_SIZE; // 93

    private final byte[] buffer = new byte[TOTAL_SIZE];

    public final CobolInteger wsIdx = new CobolInteger(buffer, OFF_IDX, 2);
    public final CobolDecimal wsVal = new CobolDecimal(buffer, OFF_VAL, 8, 2);

    // Edited output fields — display-only, written by MOVE ... TO <edited>.
    public final CobolString wsFmtFloat = new CobolString(buffer, OFF_FMT_FLOAT, 15);
    public final CobolString wsFmtCr    = new CobolString(buffer, OFF_FMT_CR, 12);

    // WS-CASES group: 7 x S9(6)V99, overlaid by WS-CASE-VAL OCCURS 7 (REDEFINES).
    public final CobolTable<CobolDecimal> wsCaseVal = new CobolTable<>(
        CASE_COUNT, CASE_COUNT, null,
        index -> new CobolDecimal(buffer, OFF_CASES + (index - 1) * CASE_ELEM_SIZE, 8, 2));

    public L1Cob04() {
        // VALUE clauses on the FILLER items inside WS-CASES.
        wsCaseVal.get(1).set("0.00");
        wsCaseVal.get(2).set("0.05");
        wsCaseVal.get(3).set("-0.05");
        wsCaseVal.get(4).set("1234.50");
        wsCaseVal.get(5).set("-1234.50");
        wsCaseVal.get(6).set("999999.99");
        wsCaseVal.get(7).set("-999999.99");
    }

    public static void main(String[] args) {
        L1Cob04 ws = new L1Cob04();

        for (ws.wsIdx.set(1); ws.wsIdx.get() <= CASE_COUNT; ws.wsIdx.increment(1)) {
            int idx = ws.wsIdx.get();

            // MOVE WS-CASE-VAL(WS-IDX) TO WS-VAL
            ws.wsVal.set(ws.wsCaseVal.get(idx).get());

            // MOVE WS-VAL TO WS-FMT-FLOAT  (edited picture $$,$$$,$$9.99-)
            ws.wsFmtFloat.set(formatFloat(ws.wsVal.get()));

            // MOVE WS-VAL TO WS-FMT-CR     (edited picture Z(5)9.99CR)
            ws.wsFmtCr.set(formatCr(ws.wsVal.get()));

            System.out.println(ws.wsIdx + "|[" + ws.wsFmtFloat.get() + "]|[" + ws.wsFmtCr.get() + "]");
        }
    }

    /**
     * Emulates PIC $$,$$$,$$9.99-  (floating currency sign, comma grouping,
     * trailing minus for negatives). Width 15.
     */
    private static String formatFloat(java.math.BigDecimal v) {
        boolean negative = v.signum() < 0;
        java.math.BigDecimal abs = v.abs().setScale(2, java.math.RoundingMode.HALF_EVEN);
        String plain = abs.toPlainString();               // e.g. "1234.50"
        int dot = plain.indexOf('.');
        String intPart = plain.substring(0, dot);
        String fracPart = plain.substring(dot + 1);

        // Group integer part with commas.
        StringBuilder grouped = new StringBuilder();
        int len = intPart.length();
        for (int i = 0; i < len; i++) {
            if (i > 0 && (len - i) % 3 == 0) grouped.append(',');
            grouped.append(intPart.charAt(i));
        }

        // Floating '$' fill: total integer field width is 9 ($$,$$$,$$9).
        String intField = grouped.toString();
        int intWidth = 9;
        StringBuilder sb = new StringBuilder();
        int pad = intWidth - intField.length();
        for (int i = 0; i < pad; i++) sb.append('$');
        sb.append(intField);
        sb.append('.').append(fracPart);
        sb.append(negative ? '-' : ' ');

        String out = sb.toString();
        // Truncate / pad to declared width 15.
        if (out.length() > 15) out = out.substring(out.length() - 15);
        while (out.length() < 15) out = " " + out;
        return out;
    }

    /**
     * Emulates PIC Z(5)9.99CR  (zero-suppressed integer, CR suffix for negatives).
     * Width 12.
     */
    private static String formatCr(java.math.BigDecimal v) {
        boolean negative = v.signum() < 0;
        java.math.BigDecimal abs = v.abs().setScale(2, java.math.RoundingMode.HALF_EVEN);
        String plain = abs.toPlainString();
        int dot = plain.indexOf('.');
        String intPart = plain.substring(0, dot);
        String fracPart = plain.substring(dot + 1);

        // Integer field width is 6 (Z(5)9). Zero-suppress leading positions.
        int intWidth = 6;
        StringBuilder intField = new StringBuilder();
        int pad = intWidth - intPart.length();
        for (int i = 0; i < pad; i++) intField.append(' ');
        intField.append(intPart);
        // Zero-suppress: replace leading zeros (after spaces) with spaces.
        String intStr = intField.toString();
        char[] chars = intStr.toCharArray();
        boolean seenNonZero = false;
        for (int i = 0; i < chars.length; i++) {
            if (chars[i] == ' ') continue;
            if (chars[i] == '0' && !seenNonZero) {
                chars[i] = ' ';
            } else {
                seenNonZero = true;
            }
        }
        String out = new String(chars) + "." + fracPart + (negative ? "CR" : "  ");

        if (out.length() > 12) out = out.substring(out.length() - 12);
        while (out.length() < 12) out = " " + out;
        return out;
    }
}