import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob01 {
/** WS-IDX PIC 9(2) VALUE 0. */
    private int wsIdx = 0;
    /** WS-AMT PIC S9(7)V99 COMP-3 VALUE 0. */
    private BigDecimal wsAmt = new BigDecimal("0.00");
    /** WS-RATE PIC S9(1)V9(4) COMP-3 VALUE 0.0825. */
    private BigDecimal wsRate = new BigDecimal("0.0825");
    /** WS-TAX-ROUND PIC S9(7)V99 COMP-3 VALUE 0. */
    private BigDecimal wsTaxRound = new BigDecimal("0.00");
    /** WS-TAX-TRUNC PIC S9(7)V99 COMP-3 VALUE 0. */
    private BigDecimal wsTaxTrunc = new BigDecimal("0.00");
    /**
    private String wsOutRound = "";
    private String wsOutTrunc = "";
    private final BigDecimal[] wsTestTable = new BigDecimal[] {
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
    private BigDecimal getWsInputAmt(int cobolIndex1Based) {
        if (cobolIndex1Based < 1 || cobolIndex1Based > wsTestTable.length) {
            throw new ArrayIndexOutOfBoundsException(
                "WS-INPUT-AMT 1-based index " + cobolIndex1Based
                + " out of bounds [1, " + wsTestTable.length + "]");
        }
        return wsTestTable[cobolIndex1Based - 1];
    }
    private void setWsInputAmt(int cobolIndex1Based, BigDecimal value) {
        if (cobolIndex1Based < 1 || cobolIndex1Based > wsTestTable.length) {
            throw new ArrayIndexOutOfBoundsException(
                "WS-INPUT-AMT 1-based index " + cobolIndex1Based
                + " out of bounds [1, " + wsTestTable.length + "]");
        }
        wsTestTable[cobolIndex1Based - 1] = Objects.requireNonNull(value);
    }
    public static void main(String[] args) {
        L1Cob01 program = new L1Cob01();
        program.run();
    }
    private void run() {
        // No PROCEDURE DIVISION statements in the source.
    }
    /** PIC S9(7)V99 COMP-3 — 5 packed bytes, scale 2. */
    private static final int AMT_SCALE = 2;
    private static final int AMT_INT_DIGITS = 7;
    /** PIC S9(1)V9(4) COMP-3 — 3 packed bytes, scale 4. */
    private static final int RATE_SCALE = 4;
    private static final int RATE_INT_DIGITS = 1;
    private static final int TAX_SCALE = 2;
    private static final int TAX_INT_DIGITS = 7;
    /** PIC -ZZZZZZ9.99 — 11 display chars (sign + 6 zero-suppressed + 1 int + '.' + 2 dec). */
    private static final int OUT_WIDTH = 11;
    private static final MathContext MC = MathContext.DECIMAL128;
    /** WS-INPUT-AMT OCCURS 10 TIMES — 1-based COBOL indexing preserved. */
    private static final BigDecimal[] wsInputAmt = new BigDecimal[11]; // index 1..10

    public static void main(String[] args) {
        // WS-RATE is not initialized in the shown fragment; assume caller/prior
        // paragraph populated it. Default to zero to keep the loop deterministic.
        BigDecimal wsRate = BigDecimal.ZERO.setScale(RATE_SCALE, RoundingMode.HALF_EVEN);

        // WS-INPUT-AMT is not initialized in the shown fragment; default each
        // slot to zero (COBOL uninitialized COMP-3 is undefined — see Section C).
        for (int i = 1; i <= 10; i++) {
            wsInputAmt[i] = BigDecimal.ZERO.setScale(AMT_SCALE, RoundingMode.HALF_EVEN);
        }

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 10
        // Loop variable is the actual COBOL variable WS-IDX (PIC 9(2)).
        int wsIdx;
        for (wsIdx = 1; wsIdx <= 10; wsIdx++) {

            // MOVE WS-INPUT-AMT(WS-IDX) TO WS-AMT
            BigDecimal wsAmt = wsInputAmt[wsIdx]
                    .setScale(AMT_SCALE, RoundingMode.HALF_EVEN);

            // COMPUTE WS-TAX-ROUND ROUNDED = WS-AMT * WS-RATE
            // ROUNDED → HALF_EVEN (banker's rounding) at target scale 2.
            BigDecimal wsTaxRound = wsAmt.multiply(wsRate, MC)
                    .setScale(TAX_SCALE, RoundingMode.HALF_EVEN);

            // COMPUTE WS-TAX-TRUNC = WS-AMT * WS-RATE
            // No ROUNDED → COBOL truncates toward zero at target scale.
            BigDecimal wsTaxTrunc = wsAmt.multiply(wsRate, MC)
                    .setScale(TAX_SCALE, RoundingMode.DOWN);

            // MOVE WS-TAX-ROUND TO WS-OUT-ROUND
            // MOVE WS-TAX-TRUNC TO WS-OUT-TRUNC
            // PIC -ZZZZZZ9.99 is an edited display field; format for DISPLAY.
            String wsOutRound = formatEdited(wsTaxRound);
            String wsOutTrunc = formatEdited(wsTaxTrunc);

            // DISPLAY WS-IDX "|" WS-OUT-ROUND "|" WS-OUT-TRUNC
            System.out.println(wsIdx + "|" + wsOutRound + "|" + wsOutTrunc);
        }
        // After loop, WS-IDX holds 11 (first failing value), matching COBOL.
    }
    private static String formatEdited(BigDecimal value) {
        BigDecimal scaled = value.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();

        // Split integer and fractional parts.
        BigDecimal intPart = abs.setScale(0, RoundingMode.DOWN);
        BigDecimal fracPart = abs.subtract(intPart).movePointRight(2);

        String intDigits = intPart.toPlainString();
        String fracDigits = String.format("%02d", fracPart.intValueExact());

        // Zero-suppress leading integer digits, keeping at least one.
        StringBuilder sb = new StringBuilder();
        boolean started = false;
        for (int i = 0; i < intDigits.length(); i++) {
            char c = intDigits.charAt(i);
            if (!started && c == '0' && i < intDigits.length() - 1) {
                sb.append(' ');
            } else {
                started = true;
                sb.append(c);
            }
        }
        String intField = sb.toString();

        // Sign position: '-' if negative, ' ' if positive.
        char sign = negative ? '-' : ' ';

        // Assemble: sign + zero-suppressed int + '.' + 2 decimals.
        String result = sign + intField + "." + fracDigits;

        // Enforce fixed width OUT_WIDTH (right-justify / pad-left with spaces).
        if (result.length() < OUT_WIDTH) {
            StringBuilder pad = new StringBuilder();
            for (int i = result.length(); i < OUT_WIDTH; i++) {
                pad.append(' ');
            }
            result = pad + result;
        } else if (result.length() > OUT_WIDTH) {
            // Overflow of edited field — COBOL would fill with asterisks.
            // Flagged in Section C; here we surface it loudly.
            throw new ArithmeticException(
                    "Edited PIC -ZZZZZZ9.99 overflow: value " + value.toPlainString()
                            + " does not fit width " + OUT_WIDTH);
        }
        return result;
    }
}