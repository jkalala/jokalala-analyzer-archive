import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob04 {
private int wsIdx = 0;
    private BigDecimal wsVal = BigDecimal.ZERO.setScale(2, RoundingMode.HALF_EVEN);
    private String wsFmtFloat = "";
    private String wsFmtCr = "";
    private final BigDecimal[] wsCaseVal = new BigDecimal[] {
        new BigDecimal("0.00").setScale(2, RoundingMode.HALF_EVEN),
        new BigDecimal("0.05").setScale(2, RoundingMode.HALF_EVEN),
        new BigDecimal("-0.05").setScale(2, RoundingMode.HALF_EVEN),
        new BigDecimal("1234.50").setScale(2, RoundingMode.HALF_EVEN),
        new BigDecimal("-1234.50").setScale(2, RoundingMode.HALF_EVEN),
        new BigDecimal("999999.99").setScale(2, RoundingMode.HALF_EVEN),
        new BigDecimal("-999999.99").setScale(2, RoundingMode.HALF_EVEN)
    };
    private static final MathContext MC = MathContext.DECIMAL128;
    /**
    private static String formatFloatCurrency(BigDecimal value) {
        BigDecimal scaled = value.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();
        String plain = abs.toPlainString();
        int dot = plain.indexOf('.');
        String intPart = plain.substring(0, dot);
        String fracPart = plain.substring(dot + 1);
        StringBuilder grouped = new StringBuilder();
        int count = 0;
        for (int i = intPart.length() - 1; i >= 0; i--) {
            grouped.insert(0, intPart.charAt(i));
            count++;
            if (count % 3 == 0 && i > 0) {
                grouped.insert(0, ',');
            }
        }
        String body = "$" + grouped + "." + fracPart;
        return negative ? body + "-" : body + " ";
    }
    private static String formatCr(BigDecimal value) {
        BigDecimal scaled = value.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();
        String plain = abs.toPlainString();
        int dot = plain.indexOf('.');
        String intPart = plain.substring(0, dot);
        String fracPart = plain.substring(dot + 1);
        // Zero-suppress leading integer digits (Z(5)9 => up to 6 integer positions).
        String suppressed = intPart.replaceFirst("^0+(?=\\d)", "");
        if (suppressed.isEmpty()) {
            suppressed = "0";
        }
        String body = suppressed + "." + fracPart;
        return negative ? body + "CR" : body + "  ";
    }
    public static void main(String[] args) {
        L1Cob04 program = new L1Cob04();

        // PROCEDURE DIVISION body is empty in the source program.
        // Working-storage initial values are established above; no executable
        // statements follow. Retain the initialized state for inspection.
        Objects.requireNonNull(program.wsCaseVal);
    }
    public void mainPara() {
        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 7
        // The loop variable is the actual COBOL variable wsIdx; after the
        // loop it holds the first failing value (8).
        for (wsIdx = 1; wsIdx <= 7; wsIdx++) {
            // MOVE WS-CASE-VAL(WS-IDX) TO WS-VAL
            wsVal = wsCaseVal(wsIdx).setScale(2, RoundingMode.HALF_EVEN);

            // MOVE WS-VAL TO WS-FMT-FLOAT  (numeric → edited display)
            wsFmtFloat = editFloat(wsVal);

            // MOVE WS-VAL TO WS-FMT-CR
            // WS-FMT-CR has no PIC in the dictionary (zero-length). We mirror
            // the numeric value as a plain string so the DISPLAY below is
            // well-defined; see Migration Notes for the ambiguity.
            wsFmtCr = wsVal.toPlainString();

            // DISPLAY WS-IDX "|[" WS-FMT-FLOAT "]|[" WS-FMT-CR "]"
            System.out.println(
                String.format("%02d", wsIdx)
                    + "|[" + wsFmtFloat + "]|[" + wsFmtCr + "]");
        }
    }
    /** 1-based accessor mirroring COBOL WS-CASE-VAL(index). */
    private BigDecimal wsCaseVal(int oneBasedIndex) {
        if (oneBasedIndex < 1 || oneBasedIndex > wsCaseVal.length) {
            throw new ArrayIndexOutOfBoundsException(
                "COBOL 1-based index " + oneBasedIndex
                    + " out of WS-CASE-VAL bounds [1, " + wsCaseVal.length + "]");
        }
        return wsCaseVal[oneBasedIndex - 1];
    }
    private void setWsCaseVal(int oneBasedIndex, BigDecimal value) {
        if (oneBasedIndex < 1 || oneBasedIndex > wsCaseVal.length) {
            throw new ArrayIndexOutOfBoundsException(
                "COBOL 1-based index " + oneBasedIndex
                    + " out of WS-CASE-VAL bounds [1, " + wsCaseVal.length + "]");
        }
        wsCaseVal[oneBasedIndex - 1] =
            Objects.requireNonNull(value, "value").setScale(2, RoundingMode.HALF_EVEN);
    }
    private static String editFloat(BigDecimal value) {
        BigDecimal scaled = value.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();

        // Integer part limited to 6 digits per S9(6)V99 source.
        long intPart = abs.setScale(0, RoundingMode.DOWN).longValueExact();
        int fracPart = abs.subtract(new BigDecimal(intPart))
                          .movePointRight(2)
                          .intValueExact();

        // $$,$$$,$$9.99 → zero-suppressed with floating $ and comma insertion.
        String intDigits = Long.toString(intPart);
        StringBuilder grouped = new StringBuilder();
        int len = intDigits.length();
        for (int i = 0; i < len; i++) {
            grouped.append(intDigits.charAt(i));
            int remaining = len - i - 1;
            if (remaining > 0 && remaining % 3 == 0) {
                grouped.append(',');
            }
        }
        String frac = String.format("%02d", fracPart);
        String sign = negative ? "-" : " ";
        return "$" + grouped + "." + frac + sign;
    }
}
