import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public class L1Cob04 {
/** WS-IDX PIC 9(2) → int. */
    private int wsIdx;
    /** WS-VAL PIC S9(6)V99 → BigDecimal. */
    private BigDecimal wsVal = BigDecimal.ZERO;
    /** WS-FMT-FLOAT PIC $$,$$$,$$9.99- → int per dictionary (edited field; see class notes). */
    private String wsFmtFloat = "";
    /** WS-FMT-CR PIC Z(5)9.99CR → no storage per dictionary; rendered on demand. */
    private String wsFmtCr = "";
    /**
    private final List<BigDecimal> wsCaseVal = new ArrayList<>();
    /** Scale used for S9(6)V99 fields. */
    private static final int SCALE = 2;
    /** MathContext used for scaled decimal arithmetic. */
    private static final MathContext MC = new MathContext(9, RoundingMode.HALF_EVEN);
    public L1Cob04() {
        // Initial values from the COBOL VALUE clauses on the WS-CASES entries.
        wsCaseVal.add(new BigDecimal("0.00"));
        wsCaseVal.add(new BigDecimal("0.05"));
        wsCaseVal.add(new BigDecimal("-0.05"));
        wsCaseVal.add(new BigDecimal("1234.50"));
        wsCaseVal.add(new BigDecimal("-1234.50"));
        wsCaseVal.add(new BigDecimal("999999.99"));
        wsCaseVal.add(new BigDecimal("-999999.99"));
    }
    /** WS-CASE-VAL OCCURS 7 TIMES — 1-based accessor (k is 1..7). */
    public BigDecimal getWsCaseVal(int k) {
        return wsCaseVal.get(k - 1);
    }
    /** WS-CASE-VAL OCCURS 7 TIMES — 1-based setter (k is 1..7). */
    public void setWsCaseVal(int k, BigDecimal value) {
        wsCaseVal.set(k - 1, Objects.requireNonNull(value).setScale(SCALE, RoundingMode.HALF_EVEN));
    }
    /** WS-CASES view: the same shared buffer, exposed as an unmodifiable list. */
    public List<BigDecimal> getWsCases() {
        return java.util.Collections.unmodifiableList(wsCaseVal);
    }
    public String renderWsFmtFloat(BigDecimal value) {
        BigDecimal v = value.setScale(SCALE, RoundingMode.HALF_EVEN);
        boolean negative = v.signum() < 0;
        BigDecimal abs = v.abs();
        String body = String.format("%,.2f", abs);
        // Picture width: $$,$$$,$$9.99- → 13 characters.
        String padded = padLeft(body, 12);
        return padded + (negative ? "-" : " ");
    }
    public String renderWsFmtCr(BigDecimal value) {
        BigDecimal v = value.setScale(SCALE, RoundingMode.HALF_EVEN);
        boolean negative = v.signum() < 0;
        BigDecimal abs = v.abs();
        String body = String.format("%.2f", abs);
        // Picture width: Z(5)9.99 → 9 characters (zero-suppressed leading).
        String padded = padLeft(body, 9);
        return padded + (negative ? "CR" : "  ");
    }
    private static String padLeft(String s, int width) {
        if (s.length() >= width) {
            return s;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = s.length(); i < width; i++) {
            sb.append(' ');
        }
        sb.append(s);
        return sb.toString();
    }
    public int getWsIdx() {
        return wsIdx;
    }
    public void setWsIdx(int wsIdx) {
        this.wsIdx = wsIdx;
    }
    public BigDecimal getWsVal() {
        return wsVal;
    }
    public void setWsVal(BigDecimal wsVal) {
        this.wsVal = Objects.requireNonNull(wsVal).setScale(SCALE, RoundingMode.HALF_EVEN);
    }
    public int getWsFmtFloat() {
        return wsFmtFloat;
    }
    public void setWsFmtFloat(int wsFmtFloat) {
        this.wsFmtFloat = wsFmtFloat;
    }
    public String getWsFmtCr() {
        return wsFmtCr;
    }
    public void setWsFmtCr(String wsFmtCr) {
        this.wsFmtCr = wsFmtCr;
    }
    public static void main(String[] args) {
        L1Cob04 program = new L1Cob04();
        // No PROCEDURE DIVISION statements were present in the source to translate.
        // The instance is constructed so the WORKING-STORAGE initial values are established.
        Objects.requireNonNull(program);
    }
    /** WS-IDX PIC 9(2) DISPLAY -> int */
    /** WS-VAL PIC S9(6)V99 DISPLAY -> BigDecimal */
    /** WS-FMT-FLOAT PIC $$,$$$,$$9.99- DISPLAY -> edited output held as String */
    /** WS-FMT-CR (no PIC given, 0-byte layout) -> edited output held as String */
    public void mainPara() {
        for (wsIdx = 1; wsIdx <= 7; wsIdx++) {
            // MOVE WS-CASE-VAL(WS-IDX) TO WS-VAL  (COBOL index is 1-based)
            wsVal = wsCaseVal.get(wsIdx - 1);

            // MOVE WS-VAL TO WS-FMT-FLOAT
            wsFmtFloat = formatEdited(wsVal);

            // MOVE WS-VAL TO WS-FMT-CR
            wsFmtCr = formatEdited(wsVal);

            // DISPLAY WS-IDX "|[" WS-FMT-FLOAT "]|[" WS-FMT-CR "]"
            System.out.println(wsIdx + "|[" + wsFmtFloat + "]|[" + wsFmtCr + "]");
        }
    }
    private String formatEdited(BigDecimal value) {
        BigDecimal v = Objects.requireNonNull(value, "value");
        v = v.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = v.signum() < 0;
        BigDecimal magnitude = v.abs();
        String plain = magnitude.toPlainString();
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
        String sign = negative ? "-" : " ";
        return "$" + grouped + "." + fracPart + sign;
    }
}
