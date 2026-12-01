import java.math.BigDecimal;
import java.math.RoundingMode;

public class L1Cob01 {

    // 01 WS-IDX PIC 9(2) VALUE 0.
    private static int wsIdx = 0;

    // 01 WS-AMT PIC S9(7)V99 COMP-3 VALUE 0.
    private static BigDecimal wsAmt = new BigDecimal("0.00");

    // 01 WS-RATE PIC S9(1)V9(4) COMP-3 VALUE 0.0825.
    private static BigDecimal wsRate = new BigDecimal("0.0825");

    // 01 WS-TAX-ROUND PIC S9(7)V99 COMP-3 VALUE 0.
    private static BigDecimal wsTaxRound = new BigDecimal("0.00");

    // 01 WS-TAX-TRUNC PIC S9(7)V99 COMP-3 VALUE 0.
    private static BigDecimal wsTaxTrunc = new BigDecimal("0.00");

    // 01 WS-OUT-ROUND PIC -ZZZZZZ9.99.
    private static String wsOutRound = "";

    // 01 WS-OUT-TRUNC PIC -ZZZZZZ9.99.
    private static String wsOutTrunc = "";

    // 01 WS-TEST-TABLE.
    //    05 FILLER PIC S9(7)V99 COMP-3 VALUE ... (10 entries)
    // 01 FILLER REDEFINES WS-TEST-TABLE.
    //    05 WS-INPUT-AMT PIC S9(7)V99 COMP-3 OCCURS 10 TIMES.
    private static final BigDecimal[] wsInputAmt = new BigDecimal[] {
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

    // PROCEDURE DIVISION.
    // MAIN-PARA.
    public static void main(String[] args) {
        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 10
        for (wsIdx = 1; wsIdx <= 10; wsIdx++) {
            // MOVE WS-INPUT-AMT(WS-IDX) TO WS-AMT
            wsAmt = wsInputAmt[wsIdx - 1];

            // COMPUTE WS-TAX-ROUND ROUNDED = WS-AMT * WS-RATE
            wsTaxRound = wsAmt.multiply(wsRate).setScale(2, RoundingMode.HALF_UP);

            // COMPUTE WS-TAX-TRUNC = WS-AMT * WS-RATE
            wsTaxTrunc = wsAmt.multiply(wsRate).setScale(2, RoundingMode.DOWN);

            // MOVE WS-TAX-ROUND TO WS-OUT-ROUND
            wsOutRound = formatEdited(wsTaxRound);

            // MOVE WS-TAX-TRUNC TO WS-OUT-TRUNC
            wsOutTrunc = formatEdited(wsTaxTrunc);

            // DISPLAY WS-IDX "|" WS-OUT-ROUND "|" WS-OUT-TRUNC
            System.out.println(wsIdx + "|" + wsOutRound + "|" + wsOutTrunc);
        }
        // STOP RUN.
    }

    /**
     * Emulates PIC -ZZZZZZ9.99 editing:
     *  - leading zeros suppressed (Z)
     *  - sign as leading '-' for negative, space for positive/zero
     *  - decimal point and exactly 2 decimal digits
     *  - integer part width up to 7 digits
     */
    private static String formatEdited(BigDecimal value) {
        BigDecimal scaled = value.setScale(2, RoundingMode.DOWN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();

        // Integer part with leading-zero suppression (Z editing)
        String intPart = abs.toBigInteger().toString();
        // Fractional part, always 2 digits
        String fracPart = abs.subtract(new BigDecimal(abs.toBigInteger()))
                .setScale(2, RoundingMode.DOWN)
                .toPlainString()
                .substring(2); // strip "0."

        // Sign character: '-' if negative, space otherwise
        String sign = negative ? "-" : " ";

        return sign + intPart + "." + fracPart;
    }
}