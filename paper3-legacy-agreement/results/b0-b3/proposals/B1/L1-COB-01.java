public class L1Cob01 {

    /** WS-TEST-TABLE / FILLER REDEFINES WS-TEST-TABLE (WS-INPUT-AMT OCCURS 10). */
    private static final class WsTestTable {
        // 10 entries * 5 bytes (COMP-3 S9(7)V99 = 9 digits -> 5 bytes)
        private final byte[] buffer = new byte[50];

        public static final class WsInputAmt {
            private final byte[] buffer;
            private final int baseOffset;

            WsInputAmt(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }

            public final CobolDecimal value =
                new CobolDecimal(buffer, baseOffset, 5, 2, true);
        }

        public final CobolTable<WsInputAmt> wsInputAmt = new CobolTable<>(10, 10, null,
            index -> new WsInputAmt(buffer, (index - 1) * 5));

        WsTestTable() {
            // Initial VALUE clauses from the FILLER entries (in declaration order).
            String[] initial = {
                "100.00", "10.06", "10.18", "-10.06", "-10.18",
                "0.00", "0.06", "999999.99", "-999999.99", "33.33"
            };
            for (int i = 0; i < initial.length; i++) {
                wsInputAmt.get(i + 1).value.set(initial[i]);
            }
        }
    }

    public static void main(String[] args) {
        // 01 WS-IDX PIC 9(2) VALUE 0.
        CobolInteger wsIdx = new CobolInteger(0, 2);

        // 01 WS-AMT PIC S9(7)V99 COMP-3 VALUE 0.
        CobolDecimal wsAmt = new CobolDecimal("0", 2);
        // NOTE: standalone CobolDecimal(String,int) is display-backed; use a buffer-backed
        // COMP-3 view to preserve packed semantics.
        byte[] wsAmtBuf = new byte[5];
        CobolDecimal wsAmtPacked = new CobolDecimal(wsAmtBuf, 0, 5, 2, true);
        wsAmtPacked.set("0");

        // 01 WS-RATE PIC S9(1)V9(4) COMP-3 VALUE 0.0825.
        byte[] wsRateBuf = new byte[3]; // 5 digits -> 3 bytes
        CobolDecimal wsRate = new CobolDecimal(wsRateBuf, 0, 3, 4, true);
        wsRate.set("0.0825");

        // 01 WS-TAX-ROUND PIC S9(7)V99 COMP-3 VALUE 0.
        byte[] wsTaxRoundBuf = new byte[5];
        CobolDecimal wsTaxRound = new CobolDecimal(wsTaxRoundBuf, 0, 5, 2, true);
        wsTaxRound.set("0");

        // 01 WS-TAX-TRUNC PIC S9(7)V99 COMP-3 VALUE 0.
        byte[] wsTaxTruncBuf = new byte[5];
        CobolDecimal wsTaxTrunc = new CobolDecimal(wsTaxTruncBuf, 0, 5, 2, true);
        wsTaxTrunc.set("0");

        // 01 WS-OUT-ROUND PIC -ZZZZZZ9.99.  (edited display field, 12 chars)
        byte[] wsOutRoundBuf = new byte[12];
        CobolString wsOutRound = new CobolString(wsOutRoundBuf, 0, 12);
        wsOutRound.clear();

        // 01 WS-OUT-TRUNC PIC -ZZZZZZ9.99.
        byte[] wsOutTruncBuf = new byte[12];
        CobolString wsOutTrunc = new CobolString(wsOutTruncBuf, 0, 12);
        wsOutTrunc.clear();

        WsTestTable wsTestTable = new WsTestTable();

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 10
        for (wsIdx.set(1); wsIdx.get() <= 10; wsIdx.increment(1)) {
            int idx = wsIdx.get();

            // MOVE WS-INPUT-AMT(WS-IDX) TO WS-AMT
            wsAmtPacked.set(wsTestTable.wsInputAmt.get(idx).value.get());

            // COMPUTE WS-TAX-ROUND ROUNDED = WS-AMT * WS-RATE
            java.math.BigDecimal product =
                wsAmtPacked.get().multiply(wsRate.get(), java.math.MathContext.DECIMAL128);
            wsTaxRound.set(product.setScale(2, java.math.RoundingMode.HALF_EVEN));

            // COMPUTE WS-TAX-TRUNC = WS-AMT * WS-RATE  (no ROUNDED -> truncate toward zero)
            wsTaxTrunc.set(product.setScale(2, java.math.RoundingMode.DOWN));

            // MOVE WS-TAX-ROUND TO WS-OUT-ROUND  (edited PIC -ZZZZZZ9.99)
            wsOutRound.set(formatEdited(wsTaxRound.get()));

            // MOVE WS-TAX-TRUNC TO WS-OUT-TRUNC
            wsOutTrunc.set(formatEdited(wsTaxTrunc.get()));

            // DISPLAY WS-IDX "|" WS-OUT-ROUND "|" WS-OUT-TRUNC
            System.out.println(wsIdx + "|" + wsOutRound.get() + "|" + wsOutTrunc.get());
        }
        // STOP RUN -> end of main
    }

    /**
     * Emulates PIC -ZZZZZZ9.99 editing:
     *  - leading zero suppression (Z) replaced by spaces
     *  - a single leading sign position ('-' or space)
     *  - decimal point and two trailing digits always shown
     * Width: 1 (sign) + 6 (Z) + 1 (.) + 2 (99) = 10 chars.
     */
    private static String formatEdited(java.math.BigDecimal value) {
        java.math.BigDecimal scaled = value.setScale(2, java.math.RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        java.math.BigDecimal abs = scaled.abs();

        // Integer part, zero-suppressed to 6 digits.
        String intPart = abs.toBigInteger().toString();
        if (intPart.length() > 6) {
            // Overflow of edited field: COBOL would fill with asterisks; we flag loudly.
            throw new ArithmeticException(
                "Edited PIC -ZZZZZZ9.99 overflow: integer part '" + intPart + "' exceeds 6 digits");
        }
        StringBuilder sb = new StringBuilder(10);
        sb.append(negative ? '-' : ' ');
        int pad = 6 - intPart.length();
        for (int i = 0; i < pad; i++) {
            sb.append(' ');
        }
        sb.append(intPart);
        sb.append('.');
        int frac = abs.remainder(java.math.BigDecimal.ONE)
                      .movePointRight(2).intValue();
        sb.append(String.format("%02d", frac));
        return sb.toString();
    }
}