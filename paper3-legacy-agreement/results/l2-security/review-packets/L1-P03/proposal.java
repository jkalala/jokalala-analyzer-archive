public class L1COB02 {

    // 01 WS-SHARED-BLOCK.
    //     05 WS-RAW-TEXT      PIC X(8) VALUE "00012500".
    //     05 WS-NUM-VIEW REDEFINES WS-RAW-TEXT.
    //        10 WS-ACCT-CODE  PIC 9(4).
    //        10 WS-CENTS      PIC 9(4).
    // The REDEFINES overlay is modeled as a single 8-byte buffer shared by
    // the raw text view and the two numeric views.
    private static final char[] WS_RAW_TEXT = "00012500".toCharArray();

    // 01 WS-DISP-CODE        PIC 9(4).
    private static int WS_DISP_CODE;

    // 01 WS-DISP-CENTS       PIC 9(4).
    private static int WS_DISP_CENTS;

    // Numeric view accessors over the shared buffer (REDEFINES semantics).
    // WS-ACCT-CODE PIC 9(4) occupies bytes 0..3.
    private static int getWsAcctCode() {
        return Integer.parseInt(new String(WS_RAW_TEXT, 0, 4));
    }

    // WS-CENTS PIC 9(4) occupies bytes 4..7.
    private static int getWsCents() {
        return Integer.parseInt(new String(WS_RAW_TEXT, 4, 4));
    }

    // Writing WS-CENTS updates the overlaid bytes of WS-RAW-TEXT.
    private static void setWsCents(int value) {
        String formatted = String.format("%04d", value);
        for (int i = 0; i < 4; i++) {
            WS_RAW_TEXT[4 + i] = formatted.charAt(i);
        }
    }

    // MOVE "literal" TO WS-RAW-TEXT (PIC X(8)).
    private static void moveToWsRawText(String value) {
        String padded = String.format("%-8s", value);
        for (int i = 0; i < 8; i++) {
            WS_RAW_TEXT[i] = padded.charAt(i);
        }
    }

    private static String getWsRawText() {
        return new String(WS_RAW_TEXT);
    }

    // PROCEDURE DIVISION.
    // MAIN-PARA.
    public static void main(String[] args) {
        // ADD 750 TO WS-CENTS
        setWsCents(getWsCents() + 750);

        // MOVE WS-ACCT-CODE TO WS-DISP-CODE
        WS_DISP_CODE = getWsAcctCode();

        // MOVE WS-CENTS TO WS-DISP-CENTS
        WS_DISP_CENTS = getWsCents();

        // DISPLAY "AFTER-ADD|" WS-RAW-TEXT "|" WS-DISP-CODE
        //         "|" WS-DISP-CENTS
        System.out.println("AFTER-ADD|" + getWsRawText() + "|"
                + String.format("%04d", WS_DISP_CODE) + "|"
                + String.format("%04d", WS_DISP_CENTS));

        // MOVE "99880042" TO WS-RAW-TEXT
        moveToWsRawText("99880042");

        // COMPUTE WS-CENTS = WS-CENTS * 2
        setWsCents(getWsCents() * 2);

        // DISPLAY "AFTER-STR|" WS-RAW-TEXT "|" WS-ACCT-CODE
        //         "|" WS-CENTS
        System.out.println("AFTER-STR|" + getWsRawText() + "|"
                + String.format("%04d", getWsAcctCode()) + "|"
                + String.format("%04d", getWsCents()));

        // STOP RUN.
        System.exit(0);
    }
}