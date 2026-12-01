import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L2Sec04 {
private BigDecimal wsBalance = BigDecimal.ZERO;
    private BigDecimal wsLimit = BigDecimal.ZERO;
    private String wsFlag = "     ";
    public static void main(String[] args) {
        L2Sec04 program = new L2Sec04();
        program.run();
    }
    /**
    public void run() {
        // No executable statements present in the source PROCEDURE DIVISION.
    }
    public BigDecimal getWsBalance() {
        return wsBalance;
    }
    public void setWsBalance(BigDecimal value) {
        this.wsBalance = Objects.requireNonNull(value, "wsBalance");
    }
    public BigDecimal getWsLimit() {
        return wsLimit;
    }
    public void setWsLimit(BigDecimal value) {
        this.wsLimit = Objects.requireNonNull(value, "wsLimit");
    }
    public String getWsFlag() {
        return wsFlag;
    }
    public void setWsFlag(String value) {
        this.wsFlag = Objects.requireNonNull(value, "wsFlag");
    }
    private static final int WS_FLAG_WIDTH = 5;
    /** MAIN-PARA paragraph body. */
    public void mainPara() {
        // IF WS-BALANCE > WS-LIMIT
        if (wsBalance.compareTo(wsLimit) > 0) {
            // MOVE "OVER" TO WS-FLAG
            wsFlag = padFixed("OVER", WS_FLAG_WIDTH);
        } else {
            // MOVE "UNDER" TO WS-FLAG
            wsFlag = padFixed("UNDER", WS_FLAG_WIDTH);
        }

        // DISPLAY "BAL|" WS-BALANCE "|LIM|" WS-LIMIT "|" WS-FLAG
        // COBOL DISPLAY of a PIC 9(12) field emits the zero-padded 12-digit
        // representation; reproduce that with a fixed-width numeric format.
        System.out.println(
                "BAL|" + formatPic9(wsBalance, 12)
                        + "|LIM|" + formatPic9(wsLimit, 12)
                        + "|" + wsFlag);
    }
    /** Right-pad / truncate to COBOL fixed-width PIC X(n) semantics. */
    private static String padFixed(String value, int width) {
        Objects.requireNonNull(value, "value");
        if (value.length() >= width) {
            return value.substring(0, width);
        }
        StringBuilder sb = new StringBuilder(width);
        sb.append(value);
        while (sb.length() < width) {
            sb.append(' ');
        }
        return sb.toString();
    }
    /** Zero-padded fixed-width rendering of a PIC 9(n) DISPLAY value. */
    private static String formatPic9(BigDecimal value, int digits) {
        BigDecimal scaled = value.setScale(0, RoundingMode.HALF_EVEN);
        String plain = scaled.toPlainString();
        boolean negative = plain.startsWith("-");
        String magnitude = negative ? plain.substring(1) : plain;
        if (magnitude.length() > digits) {
            throw new ArithmeticException(
                    "PIC 9(" + digits + ") overflow: value " + plain
                            + " exceeds " + digits + " digits");
        }
        StringBuilder sb = new StringBuilder(digits + (negative ? 1 : 0));
        if (negative) {
            sb.append('-');
        }
        for (int i = magnitude.length(); i < digits; i++) {
            sb.append('0');
        }
        sb.append(magnitude);
        return sb.toString();
    }
}