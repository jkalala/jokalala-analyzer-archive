public class L1Cob04 {

    // 01 WS-CASES / FILLER REDEFINES WS-CASES -> WS-CASE-VAL OCCURS 7 TIMES
    // Values are PIC S9(6)V99, i.e. two implied decimal places.
    private static final double[] WS_CASE_VAL = {
         0.00,
         0.05,
        -0.05,
      1234.50,
     -1234.50,
    999999.99,
   -999999.99
    };

    public static void main(String[] args) {
        // 01 WS-IDX PIC 9(2).
        int wsIdx;
        // 01 WS-VAL PIC S9(6)V99.
        double wsVal;
        // 01 WS-FMT-FLOAT PIC $$,$$$,$$9.99-.
        String wsFmtFloat;
        // 01 WS-FMT-CR PIC Z(5)9.99CR.
        String wsFmtCr;

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 7
        for (wsIdx = 1; wsIdx <= 7; wsIdx++) {
            // MOVE WS-CASE-VAL(WS-IDX) TO WS-VAL
            wsVal = WS_CASE_VAL[wsIdx - 1];
            // MOVE WS-VAL TO WS-FMT-FLOAT
            wsFmtFloat = formatFloat(wsVal);
            // MOVE WS-VAL TO WS-FMT-CR
            wsFmtCr = formatCr(wsVal);
            // DISPLAY WS-IDX "|[" WS-FMT-FLOAT "]|[" WS-FMT-CR "]"
            System.out.println(wsIdx + "|[" + wsFmtFloat + "]|[" + wsFmtCr + "]");
        }
        // STOP RUN.
    }

    /**
     * Emulates PIC $$,$$$,$$9.99- (floating currency sign, comma grouping,
     * two decimals, trailing minus for negatives).
     * Picture: $$,$$$,$$9.99-  -> up to 9 integer digits, 2 decimals.
     */
    private static String formatFloat(double value) {
        boolean negative = value < 0;
        double abs = Math.abs(value);
        // Round to 2 decimal places (COBOL rounds on MOVE to edited field).
        long cents = Math.round(abs * 100.0);
        long intPart = cents / 100;
        long fracPart = cents % 100;

        String intStr = Long.toString(intPart);
        // Group integer digits with commas.
        StringBuilder grouped = new StringBuilder();
        int len = intStr.length();
        for (int i = 0; i < len; i++) {
            if (i > 0 && (len - i) % 3 == 0) {
                grouped.append(',');
            }
            grouped.append(intStr.charAt(i));
        }
        String fracStr = String.format("%02d", fracPart);
        String body = grouped.toString() + "." + fracStr;
        // Trailing minus sign for negatives.
        return negative ? body + "-" : body + " ";
    }

    /**
     * Emulates PIC Z(5)9.99CR (zero-suppressed integer part, two decimals,
     * CR suffix for negatives, blank suffix for positives/zero).
     * Picture: Z(5)9.99CR -> up to 6 integer digits, 2 decimals.
     */
    private static String formatCr(double value) {
        boolean negative = value < 0;
        double abs = Math.abs(value);
        long cents = Math.round(abs * 100.0);
        long intPart = cents / 100;
        long fracPart = cents % 100;

        String intStr = Long.toString(intPart);
        // Zero-suppress leading integer digits (Z editing).
        intStr = intStr.replaceFirst("^0+(?=\\d)", "");
        if (intStr.isEmpty()) {
            intStr = "0";
        }
        String fracStr = String.format("%02d", fracPart);
        String body = intStr + "." + fracStr;
        // CR suffix for negatives, blanks otherwise.
        return negative ? body + "CR" : body + "  ";
    }
}