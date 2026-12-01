import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob01 {
private static final MathContext MC = MathContext.DECIMAL128;
    private int wsIdx = 0;                                   // PIC 9(2)
    private BigDecimal wsAmt = new BigDecimal("0.00");       // PIC S9(7)V99 COMP-3
    private BigDecimal wsRate = new BigDecimal("0.0825");    // PIC S9(1)V9(4) COMP-3
    private BigDecimal wsTaxRound = new BigDecimal("0.00");  // PIC S9(7)V99 COMP-3
    private BigDecimal wsTaxTrunc = new BigDecimal("0.00");  // PIC S9(7)V99 COMP-3

    // PIC -ZZZZZZ9.99 edited output fields (rendered as strings)
    private String wsOutRound = "";
    private String wsOutTrunc = "";

    // WS-TEST-TABLE / FILLER REDEFINES WS-TEST-TABLE (WS-INPUT-AMT OCCURS 10)
    // REDEFINES: same 10 x S9(7)V99 COMP-3 slots, viewed as WS-INPUT-AMT(1..10).
    private final BigDecimal[] wsInputAmt = new BigDecimal[] {
        new BigDecimal("100.00"),
        new BigDecimal("10.06"),
        new BigDecimal("10.18"),
        new BigDecimal("-10.06"),
        new BigDecimal("-10.18"),
        new BigDecimal("0.00"),
        new BigDecimal("0.06"),
        new BigDecimal("999999.99"),
        new BigDecimal("-999999.99"),
        new BigDecimal("33.33")
    };
    private static String editZzzzzz9v99(BigDecimal value) {
        BigDecimal scaled = value.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();
        // Integer part width: 7 digits (ZZZZZZ9)
        String intPart = abs.setScale(0, RoundingMode.DOWN).toBigInteger().toString();
        if (intPart.length() > 7) {
            // COBOL would size-error; we surface loudly rather than silently truncate.
            throw new ArithmeticException(
                "Edited field overflow: integer part '" + intPart + "' exceeds 7 digits");
        }
        // Zero-suppress leading positions to spaces (ZZZZZZ), keep final 9 digit.
        StringBuilder sb = new StringBuilder();
        int pad = 7 - intPart.length();
        for (int i = 0; i < pad; i++) {
            sb.append(' ');
        }
        sb.append(intPart);
        // Sign position (leading '-')
        String sign = negative ? "-" : " ";
        // Decimal fraction
        String frac = abs.remainder(BigDecimal.ONE).setScale(2, RoundingMode.HALF_EVEN)
                         .toPlainString().substring(2);
        return sign + sb.toString() + "." + frac;
    }
    public static void main(String[] args) {
        WsIdx wsIdxRec = new WsIdx();
        WsAmt wsAmtRec = new WsAmt();
        WsRate wsRateRec = new WsRate();
        WsTaxRound wsTaxRoundRec = new WsTaxRound();
        WsTaxTrunc wsTaxTruncRec = new WsTaxTrunc();
        WsOutRound wsOutRoundRec = new WsOutRound();
        WsOutTrunc wsOutTruncRec = new WsOutTrunc();
        WsInputAmtTable wsInputAmtRec = new WsInputAmtTable();

        // WS-RATE is not initialized in the shown fragment; COBOL WORKING-STORAGE
        // defaults to zero. Preserve that default explicitly.
        wsRateRec.wsRate.set(BigDecimal.ZERO);

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 10
        for (wsIdxRec.wsIdx.set(1); wsIdxRec.wsIdx.get() <= 10; wsIdxRec.wsIdx.increment(1)) {
            int idx = wsIdxRec.wsIdx.get();

            // MOVE WS-INPUT-AMT(WS-IDX) TO WS-AMT
            BigDecimal inputAmt = wsInputAmtRec.wsInputAmt.get(idx).wsInputAmt.get();
            wsAmtRec.wsAmt.set(inputAmt);

            // COMPUTE WS-TAX-ROUND ROUNDED = WS-AMT * WS-RATE
            BigDecimal product = wsAmtRec.wsAmt.get()
                .multiply(wsRateRec.wsRate.get(), MathContext.DECIMAL128);
            wsTaxRoundRec.wsTaxRound.set(
                product.setScale(2, RoundingMode.HALF_EVEN));

            // COMPUTE WS-TAX-TRUNC = WS-AMT * WS-RATE
            // COBOL default (no ROUNDED) truncates toward zero at target scale.
            wsTaxTruncRec.wsTaxTrunc.set(
                product.setScale(2, RoundingMode.DOWN));

            // MOVE WS-TAX-ROUND TO WS-OUT-ROUND
            wsOutRoundRec.wsOutRound.set(formatEdited(wsTaxRoundRec.wsTaxRound.get()));

            // MOVE WS-TAX-TRUNC TO WS-OUT-TRUNC
            wsOutTruncRec.wsOutTrunc.set(formatEdited(wsTaxTruncRec.wsTaxTrunc.get()));

            // DISPLAY WS-IDX "|" WS-OUT-ROUND "|" WS-OUT-TRUNC
            System.out.println(
                wsIdxRec.wsIdx + "|" + wsOutRoundRec.wsOutRound + "|" + wsOutTruncRec.wsOutTrunc);
        }
    }
    private void run() {
        // PROCEDURE DIVISION body is empty in the supplied source.
        // No executable statements were provided beyond data declarations.
        // Fields are initialized to their VALUE clauses above.
        Objects.requireNonNull(wsAmt);
        Objects.requireNonNull(wsRate);
        Objects.requireNonNull(wsTaxRound);
        Objects.requireNonNull(wsTaxTrunc);
        Objects.requireNonNull(wsOutRound);
        Objects.requireNonNull(wsOutTrunc);
        Objects.requireNonNull(wsInputAmt);
    }
    /** WS-IDX PIC 9(2) DISPLAY — 2 bytes. */
    private static final class WsIdx {
        private final byte[] buffer = new byte[50];
    }
    /** WS-AMT PIC S9(7)V99 COMP-3 — 5 bytes packed. */
    private static final class WsAmt {
        final CobolDecimal wsAmt = new CobolDecimal(buffer, 0, 5, 2, true, true);
    /** WS-RATE PIC S9(1)V9(4) COMP-3 — 3 bytes packed. */
    private static final class WsRate {
        final CobolDecimal wsRate = new CobolDecimal(buffer, 0, 3, 4, true, true);
    /** WS-TAX-ROUND PIC S9(7)V99 COMP-3 — 5 bytes packed. */
    private static final class WsTaxRound {
        final CobolDecimal wsTaxRound = new CobolDecimal(buffer, 0, 5, 2, true, true);
    /** WS-TAX-TRUNC PIC S9(7)V99 COMP-3 — 5 bytes packed. */
    private static final class WsTaxTrunc {
        final CobolDecimal wsTaxTrunc = new CobolDecimal(buffer, 0, 5, 2, true, true);
    /**
    private static final class WsOutRound {
        final CobolString wsOutRound = new CobolString(buffer, 0, 11);
    /** WS-OUT-TRUNC PIC -ZZZZZZ9.99 DISPLAY — 11 bytes edited numeric. */
    private static final class WsOutTrunc {
        final CobolString wsOutTrunc = new CobolString(buffer, 0, 11);
    private static final class WsTestTable {
    private static final class WsInputAmtTable {
        final CobolTable<WsInputAmtElement> wsInputAmt = new CobolTable<>(
            10, 10, null,
            index -> new WsInputAmtElement(buffer, (index - 1) * 5));

        static final class WsInputAmtElement {
            private final byte[] buffer;
            private final int baseOffset;

            WsInputAmtElement(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }

            final CobolDecimal wsInputAmt = new CobolDecimal(buffer, baseOffset, 5, 2, true, true);
        }
    private static String formatEdited(BigDecimal value) {
        BigDecimal scaled = value.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();
        // Integer part, zero-suppressed to at most 7 digits (ZZZZZZ9)
        String intPart = abs.toBigInteger().toString();
        if (intPart.length() > 7) {
            throw new ArithmeticException(
                "Edited PIC -ZZZZZZ9.99 overflow: integer part " + intPart + " exceeds 7 digits");
        }
        StringBuilder sb = new StringBuilder(11);
        sb.append(negative ? '-' : ' ');
        int pad = 7 - intPart.length();
        for (int i = 0; i < pad; i++) {
            sb.append(' ');
        }
        sb.append(intPart);
        sb.append('.');
        int frac = abs.remainder(BigDecimal.ONE).movePointRight(2).intValue();
        sb.append((char) ('0' + (frac / 10)));
        sb.append((char) ('0' + (frac % 10)));
        return sb.toString();
    }
}
}}}}}}}