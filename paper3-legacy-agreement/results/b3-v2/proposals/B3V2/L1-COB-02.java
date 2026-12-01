import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob02 {
/**
    private static final class WsSharedBlock {
        /** WS-RAW-TEXT PIC X(8) VALUE "00012500" — the shared 8-byte storage. */
        private String rawText = "00012500";
        /** WS-ACCT-CODE PIC 9(4) — first 4 chars of the shared storage. */
        int getWsAcctCode() {
            return readDisplayInt(0, 4);
        }
        void setWsAcctCode(int value) {
            writeDisplayInt(0, 4, value);
        }
        /** WS-CENTS PIC 9(4) — chars 5..8 of the shared storage. */
        int getWsCents() {
            return readDisplayInt(4, 4);
        }
        void setWsCents(int value) {
            writeDisplayInt(4, 4, value);
        }
        String getWsRawText() {
            return new String(buffer, 0, 8, java.nio.charset.StandardCharsets.US_ASCII);
        }
        void setWsRawText(String value) {
            String v = value == null ? "" : value;
            // COBOL MOVE to PIC X(8): truncate or right-pad with spaces.
            byte[] src = v.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            for (int i = 0; i < 8; i++) {
                buffer[i] = i < src.length ? src[i] : (byte) ' ';
            }
        }
    
private static final class WsDispCode {
        private int wsDispCode;
        BigDecimal getWsDispCode() {
            return wsDispCode;
        }
        void setWsDispCode(int value) {
            if (value < 0 || value > 9999) {
                throw new ArithmeticException(
                    "COBOL PIC 9(4) overflow: " + value);
            }
            this.wsDispCode = value;
        }
    /** WS-DISP-CENTS PIC 9(4). */
    private static final class WsDispCents {
        private int wsDispCents;
        BigDecimal getWsDispCents() {
            return wsDispCents;
        }
        void setWsDispCents(int value) {
            if (value < 0 || value > 9999) {
                throw new ArithmeticException(
                    "COBOL PIC 9(4) overflow: " + value);
            }
            this.wsDispCents = value;
        }
    /** Parse an unsigned zoned/display numeric field of fixed width. */
    private static BigDecimal parseDigits(String field, String fieldName) {
        String trimmed = field.trim();
        if (trimmed.isEmpty()) {
            return BigDecimal.ZERO;
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c < '0' || c > '9') {
                throw new IllegalArgumentException(
                        "Non-numeric character '" + c + "' in COBOL numeric field " + fieldName);
            }
        }
        return new BigDecimal(trimmed);
    }
    /** Format a value into exactly {@code width} digits, throwing on overflow. */
    private static String formatDigits(BigDecimal value, int width, String fieldName) {
        BigDecimal checked = requireDigits(value, width, fieldName);
        String digits = checked.toBigInteger().toString();
        StringBuilder sb = new StringBuilder(width);
        for (int i = digits.length(); i < width; i++) {
            sb.append('0');
        }
        sb.append(digits);
        return sb.toString();
    }
    /** Validate that a value fits an unsigned PIC 9(width) field. */
    private static BigDecimal requireDigits(BigDecimal value, int width, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        BigDecimal normalized = value.setScale(0, RoundingMode.HALF_EVEN);
        if (normalized.signum() < 0) {
            throw new ArithmeticException(
                    "COBOL unsigned PIC overflow: negative value " + normalized + " for " + fieldName);
        }
        BigDecimal max = BigDecimal.TEN.pow(width).subtract(BigDecimal.ONE);
        if (normalized.compareTo(max) > 0) {
            throw new ArithmeticException(
                    "COBOL PIC overflow: " + normalized + " exceeds " + width + "-digit max " + max
                            + " for " + fieldName);
        }
        return normalized;
    }
    /** Right-pad with spaces / truncate to fixed width (PIC X(n) semantics). */
    private static String padOrTruncate(String value, int width) {
        if (value == null) {
            value = "";
        }
        if (value.length() >= width) {
            return value.substring(0, width);
        }
        StringBuilder sb = new StringBuilder(value);
        while (sb.length() < width) {
            sb.append(' ');
        }
        return sb.toString();
    }
    public static void main(String[] args) {
        WsSharedBlock wsSharedBlock = new WsSharedBlock();
        WsDispCode wsDispCode = new WsDispCode();
        WsDispCents wsDispCents = new WsDispCents();

        // ADD 750 TO WS-CENTS
        // COBOL ADD to PIC 9(4) throws on overflow (no silent truncation).
        wsSharedBlock.setWsCents(wsSharedBlock.getWsCents() + 750);

        // MOVE WS-ACCT-CODE TO WS-DISP-CODE
        wsDispCode.setWsDispCode(wsSharedBlock.getWsAcctCode());

        // MOVE WS-CENTS TO WS-DISP-CENTS
        wsDispCents.setWsDispCents(wsSharedBlock.getWsCents());

        // DISPLAY "AFTER-ADD|" WS-RAW-TEXT "|" WS-DISP-CODE "|" WS-DISP-CENTS
        System.out.println(
            "AFTER-ADD|"
                + wsSharedBlock.getWsRawText()
                + "|"
                + formatDisplay(wsDispCode.getWsDispCode(), 4)
                + "|"
                + formatDisplay(wsDispCents.getWsDispCents(), 4));

        // MOVE "99880042" TO WS-RAW-TEXT
        // This overwrites the shared buffer, so WS-ACCT-CODE becomes 9988
        // and WS-CENTS becomes 0042 via the REDEFINES overlay.
        wsSharedBlock.setWsRawText("99880042");

        // COMPUTE WS-CENTS = WS-CENTS * 2
        // WS-CENTS is now 42 (from the overlay); 42 * 2 = 84.
        wsSharedBlock.setWsCents(wsSharedBlock.getWsCents() * 2);

        // DISPLAY "AFTER-STR|" WS-RAW-TEXT "|" WS-ACCT-CODE "|" WS-CENTS
        System.out.println(
            "AFTER-STR|"
                + wsSharedBlock.getWsRawText()
                + "|"
                + formatDisplay(wsSharedBlock.getWsAcctCode(), 4)
                + "|"
                + formatDisplay(wsSharedBlock.getWsCents(), 4));
    }
        private final byte[] buffer = new byte[8];
        WsSharedBlock() {
            // COBOL initializes alphanumeric fields to spaces and numeric
            // display fields to '0' bytes. The shared buffer is initialized
            // to spaces; numeric views read spaces as zero.
            java.util.Arrays.fill(buffer, (byte) ' ');
        }
        private int readDisplayInt(int offset, int length) {
            long value = 0;
            for (int i = offset; i < offset + length; i++) {
                byte b = buffer[i];
                if (b >= '0' && b <= '9') {
                    value = value * 10 + (b - '0');
                } else if (b == ' ' || b == 0) {
                    // Uninitialized / space byte treated as zero digit.
                    value = value * 10;
                } else {
                    throw new IllegalArgumentException(
                        "Non-numeric byte 0x" + Integer.toHexString(b & 0xFF)
                            + " in PIC 9 field at offset " + i);
                }
            }
            return (int) value;
        }
        private void writeDisplayInt(int offset, int length, int value) {
            if (value < 0) {
                throw new ArithmeticException(
                    "COBOL unsigned PIC 9(" + length + ") overflow: negative value " + value);
            }
            long max = 1L;
            for (int i = 0; i < length; i++) max *= 10;
            max -= 1;
            if (value > max) {
                throw new ArithmeticException(
                    "COBOL PIC 9(" + length + ") overflow: " + value + " exceeds max " + max);
            }
            int pos = offset + length - 1;
            int remaining = value;
            for (int i = 0; i < length; i++) {
                buffer[pos--] = (byte) ('0' + (remaining % 10));
                remaining /= 10;
            }
        }
    /** Zero-pad a display numeric to its declared PIC width for DISPLAY output. */
    private static String formatDisplay(int value, int width) {
        StringBuilder sb = new StringBuilder(width);
        int v = value;
        for (int i = 0; i < width; i++) {
            sb.insert(0, (char) ('0' + (v % 10)));
            v /= 10;
        }
        return sb.toString();
    }
}
}
}
