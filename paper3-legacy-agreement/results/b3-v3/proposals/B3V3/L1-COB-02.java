import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob02 {
/**
    private String wsRawText = "        "; // PIC X(8), space-initialized

    /** WS-DISP-CODE: PIC 9(4) -> int. */
    private int wsDispCode = 0;

    /** WS-DISP-CENTS: PIC 9(4) -> int. */
    private int wsDispCents = 0;

    /**
     * Decodes WS-ACCT-CODE (PIC 9(4)) from the first 4 bytes of the shared
     * buffer. Non-digit bytes are treated as 0 to avoid exceptions; this is
     * a deliberate deviation from COBOL zoned-decimal semantics.
     */
    private int getWsAcctCode() {
        return decodeDigits(wsRawText, 0, 4);
    }
    /** WS-DISP-CODE PIC 9(4) DISPLAY. */
    private int wsDispCode;
    /** WS-DISP-CENTS PIC 9(4) DISPLAY. */
    private int wsDispCents;
    /** Length of the shared buffer (WS-RAW-TEXT PIC X(8)). */
    private static final int RAW_TEXT_LENGTH = 8;
    /** Length of each numeric view (PIC 9(4)). */
    private static final int NUM_VIEW_LENGTH = 4;
    public int getWsAcctCode() {
        return parseZonedDigits(wsRawText, 0, NUM_VIEW_LENGTH);
    }
    private void setWsAcctCode(int value) {
        wsRawText = encodeDigits(value, 4) + wsRawText.substring(4);
    }
    private int getWsCents() {
        return decodeDigits(wsRawText, 4, 4);
    }
    private void setWsCents(int value) {
        wsRawText = wsRawText.substring(0, 4) + encodeDigits(value, 4);
    }
    /** Reads WS-RAW-TEXT (PIC X(8)). */
    public String getWsRawText() {
        return wsRawText;
    }
    public void setWsRawText(String value) {
        String source = Objects.requireNonNull(value, "wsRawText");
        StringBuilder sb = new StringBuilder(RAW_TEXT_LENGTH);
        for (int i = 0; i < RAW_TEXT_LENGTH; i++) {
            sb.append(i < source.length() ? source.charAt(i) : ' ');
        }
        wsRawText = sb.toString();
    }
    public int getWsDispCode() {
        return wsDispCode;
    }
    public void setWsDispCode(int value) {
        this.wsDispCode = value;
    }
    public int getWsDispCents() {
        return wsDispCents;
    }
    public void setWsDispCents(int value) {
        this.wsDispCents = value;
    }
    private static int parseZonedDigits(String buffer, int offset, int length) {
        int result = 0;
        for (int i = 0; i < length; i++) {
            int index = offset + i;
            char c = index < buffer.length() ? buffer.charAt(index) : '0';
            int digit = (c >= '0' && c <= '9') ? (c - '0') : 0;
            result = result * 10 + digit;
        }
        return result;
    }
    private static String writeZonedDigits(String buffer, int offset, int length, int value) {
        StringBuilder sb = new StringBuilder(buffer);
        while (sb.length() < offset + length) {
            sb.append(' ');
        }
        long magnitude = Math.abs((long) value);
        long modulus = 1L;
        for (int i = 0; i < length; i++) {
            modulus *= 10L;
        }
        long truncated = magnitude % modulus;
        String digits = Long.toString(truncated);
        StringBuilder padded = new StringBuilder(length);
        for (int i = digits.length(); i < length; i++) {
            padded.append('0');
        }
        padded.append(digits);
        for (int i = 0; i < length; i++) {
            sb.setCharAt(offset + i, padded.charAt(i));
        }
        return sb.toString();
    }
    public static void main(String[] args) {
        L1Cob02 program = new L1Cob02();
        program.setWsDispCode(program.getWsAcctCode());
        program.setWsDispCents(program.getWsCents());
    }
    /** WS-SHARED-BLOCK: 8-byte shared buffer (REDEFINES overlay). */
    /** Decodes a fixed-width digit substring; non-digits map to 0. */
    private static int decodeDigits(String buffer, int offset, int width) {
        int result = 0;
        for (int i = offset; i < offset + width; i++) {
            char c = buffer.charAt(i);
            int digit = (c >= '0' && c <= '9') ? (c - '0') : 0;
            result = result * 10 + digit;
        }
        return result;
    }
    /** Encodes a value as a zero-padded digit string of the given width. */
    private static String encodeDigits(int value, int width) {
        int normalized = Math.floorMod(value, (int) Math.pow(10, width));
        String digits = Integer.toString(normalized);
        StringBuilder sb = new StringBuilder(width);
        for (int i = digits.length(); i < width; i++) {
            sb.append('0');
        }
        sb.append(digits);
        return sb.toString();
    }
    public void mainPara() {
        // ADD 750 TO WS-CENTS
        setWsCents(getWsCents() + 750);

        // MOVE WS-ACCT-CODE TO WS-DISP-CODE
        wsDispCode = getWsAcctCode();

        // MOVE WS-CENTS TO WS-DISP-CENTS
        wsDispCents = getWsCents();

        // DISPLAY "AFTER-ADD|" WS-RAW-TEXT "|" WS-DISP-CODE "|" WS-DISP-CENTS
        System.out.println("AFTER-ADD|" + wsRawText + "|"
                + encodeDigits(wsDispCode, 4) + "|"
                + encodeDigits(wsDispCents, 4));

        // MOVE "99880042" TO WS-RAW-TEXT
        wsRawText = "99880042";

        // COMPUTE WS-CENTS = WS-CENTS * 2
        setWsCents(getWsCents() * 2);

        // DISPLAY "AFTER-STR|" WS-RAW-TEXT "|" WS-ACCT-CODE "|" WS-CENTS
        System.out.println("AFTER-STR|" + wsRawText + "|"
                + encodeDigits(getWsAcctCode(), 4) + "|"
                + encodeDigits(getWsCents(), 4));
    }
}
