public class L1Cob02 {

    /**
     * WS-SHARED-BLOCK — 8-byte shared buffer.
     * WS-RAW-TEXT (PIC X(8)) and WS-NUM-VIEW (REDEFINES) overlay the same bytes.
     * WS-ACCT-CODE (PIC 9(4)) at offset 0, WS-CENTS (PIC 9(4)) at offset 4.
     */
    private static final class WsSharedBlock {
        private final byte[] buffer = new byte[8];

        // WS-RAW-TEXT PIC X(8) VALUE "00012500"
        public final CobolString wsRawText = new CobolString(buffer, 0, 8);

        // WS-NUM-VIEW REDEFINES WS-RAW-TEXT — same offset 0, no new storage
        public final CobolInteger wsAcctCode = new CobolInteger(buffer, 0, 4);
        public final CobolInteger wsCents    = new CobolInteger(buffer, 4, 4);

        WsSharedBlock() {
            wsRawText.set("00012500");
        }
    }

    public static void main(String[] args) {
        WsSharedBlock wsSharedBlock = new WsSharedBlock();

        // 01 WS-DISP-CODE PIC 9(4)  (standalone, own buffer)
        CobolInteger wsDispCode = new CobolInteger(0, 4);
        // 01 WS-DISP-CENTS PIC 9(4) (standalone, own buffer)
        CobolInteger wsDispCents = new CobolInteger(0, 4);

        // MAIN-PARA
        // ADD 750 TO WS-CENTS
        wsSharedBlock.wsCents.set(wsSharedBlock.wsCents.get() + 750);

        // MOVE WS-ACCT-CODE TO WS-DISP-CODE
        wsDispCode.set(wsSharedBlock.wsAcctCode.get());

        // MOVE WS-CENTS TO WS-DISP-CENTS
        wsDispCents.set(wsSharedBlock.wsCents.get());

        // DISPLAY "AFTER-ADD|" WS-RAW-TEXT "|" WS-DISP-CODE "|" WS-DISP-CENTS
        System.out.println("AFTER-ADD|" + wsSharedBlock.wsRawText.get()
                + "|" + wsDispCode
                + "|" + wsDispCents);

        // MOVE "99880042" TO WS-RAW-TEXT
        wsSharedBlock.wsRawText.set("99880042");

        // COMPUTE WS-CENTS = WS-CENTS * 2
        wsSharedBlock.wsCents.set(wsSharedBlock.wsCents.get() * 2);

        // DISPLAY "AFTER-STR|" WS-RAW-TEXT "|" WS-ACCT-CODE "|" WS-CENTS
        System.out.println("AFTER-STR|" + wsSharedBlock.wsRawText.get()
                + "|" + wsSharedBlock.wsAcctCode
                + "|" + wsSharedBlock.wsCents);

        // STOP RUN
        return;
    }
}