import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob04 {
/** PIC S9(6)V99 — 6 integer digits + 2 decimals, signed. */
    private static final int VAL_SCALE = 2;
    private static final int VAL_INT_DIGITS = 6;
    private static final int VAL_TOTAL_DIGITS = VAL_INT_DIGITS + VAL_SCALE;
    /** PIC 9(2) — 2-digit unsigned index. */
    private static final int IDX_DIGITS = 2;
    /** OCCURS 7 TIMES over WS-CASE-VAL. */
    private static final int CASE_COUNT = 7;
    private static final MathContext MC = MathContext.DECIMAL128;
    private int wsIdx = 0;
    private BigDecimal wsVal = BigDecimal.ZERO.setScale(2, RoundingMode.HALF_EVEN);
    private String wsFmtFloat = "";
    private String wsFmtCr = "";
    private final BigDecimal[] wsCaseVal = new BigDecimal[7];
    public L1Cob04() {
        // VALUE clauses on the WS-CASES FILLER items (initial state).
        wsCaseVal[0] = new BigDecimal("0.00").setScale(VAL_SCALE, RoundingMode.HALF_EVEN);
        wsCaseVal[1] = new BigDecimal("0.05").setScale(VAL_SCALE, RoundingMode.HALF_EVEN);
        wsCaseVal[2] = new BigDecimal("-0.05").setScale(VAL_SCALE, RoundingMode.HALF_EVEN);
        wsCaseVal[3] = new BigDecimal("1234.50").setScale(VAL_SCALE, RoundingMode.HALF_EVEN);
        wsCaseVal[4] = new BigDecimal("-1234.50").setScale(VAL_SCALE, RoundingMode.HALF_EVEN);
        wsCaseVal[5] = new BigDecimal("999999.99").setScale(VAL_SCALE, RoundingMode.HALF_EVEN);
        wsCaseVal[6] = new BigDecimal("-999999.99").setScale(VAL_SCALE, RoundingMode.HALF_EVEN);
    }
    /** Assign to WS-IDX (PIC 9(2)): unsigned, 0..99, overflow throws. */
    private void setWsIdx(int value) {
        if (value < 0) {
            throw new ArithmeticException("COBOL PIC 9(2) overflow: negative value " + value);
        }
        int max = (int) Math.pow(10, IDX_DIGITS) - 1; // 99
        if (value > max) {
            throw new ArithmeticException(
                "COBOL PIC 9(2) overflow: " + value + " exceeds max " + max);
        }
        this.wsIdx = value;
    }
    /** Assign to WS-VAL (PIC S9(6)V99): scale 2, HALF_EVEN, overflow throws. */
    private void setWsVal(BigDecimal value) {
        Objects.requireNonNull(value, "WS-VAL value");
        BigDecimal scaled = value.setScale(VAL_SCALE, RoundingMode.HALF_EVEN);
        BigDecimal max = new BigDecimal("999999.99");
        if (scaled.abs().compareTo(max) > 0) {
            throw new ArithmeticException(
                "COBOL PIC S9(6)V99 overflow: " + scaled.toPlainString()
                + " exceeds magnitude " + max.toPlainString());
        }
        this.wsVal = scaled;
    }
    /** Assign to WS-CASE-VAL(i) (1-based): PIC S9(6)V99 semantics. */
    private void setWsCaseVal(int oneBasedIndex, BigDecimal value) {
        if (oneBasedIndex < 1 || oneBasedIndex > CASE_COUNT) {
            throw new ArrayIndexOutOfBoundsException(
                "COBOL 1-based index " + oneBasedIndex + " out of table bounds [1, "
                + CASE_COUNT + "]");
        }
        Objects.requireNonNull(value, "WS-CASE-VAL value");
        BigDecimal scaled = value.setScale(VAL_SCALE, RoundingMode.HALF_EVEN);
        BigDecimal max = new BigDecimal("999999.99");
        if (scaled.abs().compareTo(max) > 0) {
            throw new ArithmeticException(
                "COBOL PIC S9(6)V99 overflow at WS-CASE-VAL(" + oneBasedIndex + "): "
                + scaled.toPlainString());
        }
        wsCaseVal[oneBasedIndex - 1] = scaled;
    }
    /** Read WS-CASE-VAL(i) (1-based). */
    private BigDecimal getWsCaseVal(int oneBasedIndex) {
        if (oneBasedIndex < 1 || oneBasedIndex > CASE_COUNT) {
            throw new ArrayIndexOutOfBoundsException(
                "COBOL 1-based index " + oneBasedIndex + " out of table bounds [1, "
                + CASE_COUNT + "]");
        }
        return wsCaseVal[oneBasedIndex - 1];
    }
    /**
    private String formatFmtFloat(BigDecimal value) {
        BigDecimal scaled = value.setScale(VAL_SCALE, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();
        String plain = abs.toPlainString(); // e.g. "1234.50"
        int dot = plain.indexOf('.');
        String intPart = dot >= 0 ? plain.substring(0, dot) : plain;
        String fracPart = dot >= 0 ? plain.substring(dot + 1) : "00";
        StringBuilder grouped = new StringBuilder();
        int count = 0;
        for (int i = intPart.length() - 1; i >= 0; i--) {
            grouped.insert(0, intPart.charAt(i));
            count++;
            if (count % 3 == 0 && i > 0) {
                grouped.insert(0, ',');
            }
        }
        String body = grouped + "." + fracPart;
        return negative ? body + "-" : body + " ";
    }
    private String formatFmtCr(BigDecimal value) {
        BigDecimal scaled = value.setScale(VAL_SCALE, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();
        String plain = abs.toPlainString();
        int dot = plain.indexOf('.');
        String intPart = dot >= 0 ? plain.substring(0, dot) : plain;
        String fracPart = dot >= 0 ? plain.substring(dot + 1) : "00";
        // Z(5)9 : suppress leading zeros, keep at least one digit.
        String suppressed = intPart.replaceFirst("^0+(?=\\d)", "");
        if (suppressed.isEmpty()) {
            suppressed = "0";
        }
        String body = suppressed + "." + fracPart;
        return negative ? body + "CR" : body + "  ";
    }
    public static void main(String[] args) {
        L1Cob04 program = new L1Cob04();
        // No PROCEDURE DIVISION statements present in source — nothing to execute.
        // Working-storage initial state is established in the constructor.
        Objects.requireNonNull(program);
    }
    /** WS-IDX PIC 9(2) — 1-based loop control, mutated by PERFORM VARYING. */
    /** WS-VAL PIC S9(6)V99 — scale 2, 6 integer digits. */
    public void mainPara() {
        // The loop variable is the actual COBOL variable wsIdx (not a
        // separate counter) so post-loop value matches COBOL semantics.
        for (wsIdx = 1; wsIdx <= 7; wsIdx++) {
            // MOVE WS-CASE-VAL(WS-IDX) TO WS-VAL
            // 1-based COBOL index → 0-based Java array index.
            wsVal = wsCaseVal[wsIdx - 1];

            // MOVE WS-VAL TO WS-FMT-FLOAT
            wsFmtFloat = formatFloatEdit(wsVal);

            // MOVE WS-VAL TO WS-FMT-CR
            wsFmtCr = formatCrEdit(wsVal);

            // DISPLAY WS-IDX "|[" WS-FMT-FLOAT "]|[" WS-FMT-CR "]"
            System.out.println(wsIdx + "|[" + wsFmtFloat + "]|[" + wsFmtCr + "]");
        }
        // After the loop wsIdx == 8 (first failing value), matching COBOL.
    }
    private static String formatFloatEdit(BigDecimal value) {
        BigDecimal scaled = value.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();

        // Integer part with comma grouping, right-aligned in 6 digits.
        String intPart = abs.setScale(0, RoundingMode.DOWN).toPlainString();
        StringBuilder grouped = new StringBuilder();
        int len = intPart.length();
        for (int i = 0; i < len; i++) {
            if (i > 0 && (len - i) % 3 == 0) {
                grouped.append(',');
            }
            grouped.append(intPart.charAt(i));
        }
        // Left-pad with spaces to width 6 (COBOL floating edit).
        while (grouped.length() < 6) {
            grouped.insert(0, ' ');
        }

        String frac = abs.remainder(BigDecimal.ONE)
                .setScale(2, RoundingMode.HALF_EVEN)
                .toPlainString()
                .substring(2); // strip "0."

        String sign = negative ? "-" : " ";
        return grouped + "." + frac + sign;
    }
    private static String formatCrEdit(BigDecimal value) {
        BigDecimal scaled = value.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();

        String intPart = abs.setScale(0, RoundingMode.DOWN).toPlainString();
        StringBuilder grouped = new StringBuilder();
        int len = intPart.length();
        for (int i = 0; i < len; i++) {
            if (i > 0 && (len - i) % 3 == 0) {
                grouped.append(',');
            }
            grouped.append(intPart.charAt(i));
        }
        while (grouped.length() < 6) {
            grouped.insert(0, ' ');
        }

        String frac = abs.remainder(BigDecimal.ONE)
                .setScale(2, RoundingMode.HALF_EVEN)
                .toPlainString()
                .substring(2);

        String suffix = negative ? "CR" : "  ";
        return grouped + "." + frac + suffix;
    }
    public int getWsIdx() { return wsIdx; }
    public BigDecimal getWsVal() { return wsVal; }
    public String getWsFmtFloat() { return wsFmtFloat; }
    public String getWsFmtCr() { return wsFmtCr; }
    /** 1-based accessor mirroring COBOL WS-CASE-VAL(index). */
    /** 1-based setter mirroring COBOL MOVE ... TO WS-CASE-VAL(index). */
}