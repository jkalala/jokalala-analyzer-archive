public class L1Cob04 {

    /**
     * Working-storage group. WS-CASES and its REDEFINES overlay share one
     * 63-byte buffer; WS-CASE-VAL(1..7) are flyweight views at the same
     * offsets as the seven FILLER PIC S9(6)V99 items.
     */
    private static final class WorkingStorage {
        // Standalone 01-level items (each has its own buffer per layout rules)
        public final WsIdx wsIdx = new WsIdx();
        public final WsVal wsVal = new WsVal();
        public final WsFmtFloat wsFmtFloat = new WsFmtFloat();
        public final WsFmtCr wsFmtCr = new WsFmtCr();

        // WS-CASES / FILLER REDEFINES WS-CASES — shared 63-byte buffer
        public final WsCases wsCases = new WsCases();
        public final Filler fillerRedefines = new Filler();

        WorkingStorage() {
            // WS-CASES VALUE clauses (initial data)
            wsCases.filler0.set("0.00");
            wsCases.filler1.set("0.05");
            wsCases.filler2.set("-0.05");
            wsCases.filler3.set("1234.50");
            wsCases.filler4.set("-1234.50");
            wsCases.filler5.set("999999.99");
            wsCases.filler6.set("-999999.99");
        }
    }

    public static void main(String[] args) {
        WorkingStorage ws = new WorkingStorage();

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 7
        for (ws.wsIdx.wsIdx.set(1); ws.wsIdx.wsIdx.get() <= 7; ws.wsIdx.wsIdx.increment(1)) {
            int idx = ws.wsIdx.wsIdx.get();

            // MOVE WS-CASE-VAL(WS-IDX) TO WS-VAL
            java.math.BigDecimal caseVal = ws.fillerRedefines.wsCaseVal.get(idx).wsCaseVal.get();
            ws.wsVal.wsVal.set(caseVal);

            // MOVE WS-VAL TO WS-FMT-FLOAT  (edited picture — see migration notes)
            String fmtFloat = formatFloatEdit(ws.wsVal.wsVal.get());

            // MOVE WS-VAL TO WS-FMT-CR     (edited picture — see migration notes)
            String fmtCr = formatCrEdit(ws.wsVal.wsVal.get());

            // DISPLAY WS-IDX "|[" WS-FMT-FLOAT "]|[" WS-FMT-CR "]"
            System.out.println(ws.wsIdx.wsIdx + "|[" + fmtFloat + "]|[" + fmtCr + "]");
        }
        // STOP RUN → end of main
    }

    /**
     * Emulates PIC $$,$$$,$$9.99- (floating currency, trailing minus).
     * NOTE: This is a best-effort emulation of COBOL edited-picture semantics.
     * The generated WsFmtFloat record (PIC 1 digit) cannot hold the edited
     * output; see Section C. Human review required for exact edit behavior.
     */
    private static String formatFloatEdit(java.math.BigDecimal v) {
        boolean negative = v.signum() < 0;
        java.math.BigDecimal abs = v.abs().setScale(2, java.math.RoundingMode.HALF_EVEN);
        String plain = abs.toPlainString();          // e.g. "1234.50"
        String intPart = plain.substring(0, plain.indexOf('.'));
        String decPart = plain.substring(plain.indexOf('.') + 1);

        // Picture has 8 integer digit positions: $$,$$$,$$9
        StringBuilder intBuf = new StringBuilder();
        int digits = intPart.length();
        // Build with commas at positions matching $$,$$$,$$9
        // Positions (right-aligned): 9 9 9 , 9 9 9 , 9 9  → 8 digits, 2 commas
        String padded = String.format("%8s", intPart).replace(' ', ' ');
        // Insert commas after 3rd and 6th digit from right
        StringBuilder grouped = new StringBuilder();
        int count = 0;
        for (int i = padded.length() - 1; i >= 0; i--) {
            grouped.insert(0, padded.charAt(i));
            count++;
            if ((count == 3 || count == 6) && i > 0) {
                grouped.insert(0, ',');
            }
        }
        // Floating $ suppression: replace leading spaces with spaces (COBOL
        // floating insertion would emit $ in the leftmost significant spot).
        // We emit '$' at the first non-space position for a reasonable match.
        String g = grouped.toString();
        int firstNonSpace = 0;
        while (firstNonSpace < g.length() && g.charAt(firstNonSpace) == ' ') {
            firstNonSpace++;
        }
        if (firstNonSpace < g.length()) {
            g = g.substring(0, firstNonSpace) + "$" + g.substring(firstNonSpace + 1);
        }
        intBuf.append(g);

        String sign = negative ? "-" : " ";
        return intBuf + "." + decPart + sign;
    }

    /**
     * Emulates PIC Z(5)9.99CR (zero-suppressed, CR suffix for credit/negative).
     * NOTE: Best-effort emulation; see Section C.
     */
    private static String formatCrEdit(java.math.BigDecimal v) {
        boolean negative = v.signum() < 0;
        java.math.BigDecimal abs = v.abs().setScale(2, java.math.RoundingMode.HALF_EVEN);
        String plain = abs.toPlainString();
        String intPart = plain.substring(0, plain.indexOf('.'));
        String decPart = plain.substring(plain.indexOf('.') + 1);

        // 6 integer positions: Z(5)9 → zero-suppress leading, last always shown
        String padded = String.format("%6s", intPart);
        StringBuilder sb = new StringBuilder();
        boolean seenNonZero = false;
        for (int i = 0; i < padded.length(); i++) {
            char c = padded.charAt(i);
            if (c == ' ') {
                sb.append(' ');
            } else if (c == '0' && !seenNonZero && i < padded.length() - 1) {
                sb.append(' ');
            } else {
                seenNonZero = true;
                sb.append(c);
            }
        }
        String sign = negative ? "CR" : "  ";
        return sb + "." + decPart + sign;
    }
}