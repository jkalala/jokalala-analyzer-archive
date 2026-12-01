public class L1Cob02 {

    public static void main(String[] args) {
        WsSharedBlock wsSharedBlock = new WsSharedBlock();
        WsDispCode wsDispCode = new WsDispCode();
        WsDispCents wsDispCents = new WsDispCents();

        // VALUE "00012500" on WS-RAW-TEXT (overlays WS-ACCT-CODE=0001, WS-CENTS=2500)
        wsSharedBlock.wsRawText.set("00012500");

        // ADD 750 TO WS-CENTS  (WS-CENTS is a REDEFINES view at offset 4)
        wsSharedBlock.wsNumView.wsCents.set(
            wsSharedBlock.wsNumView.wsCents.get() + 750);

        // MOVE WS-ACCT-CODE TO WS-DISP-CODE
        wsDispCode.wsDispCode.set(wsSharedBlock.wsNumView.wsAcctCode.get());

        // MOVE WS-CENTS TO WS-DISP-CENTS
        wsDispCents.wsDispCents.set(wsSharedBlock.wsNumView.wsCents.get());

        // DISPLAY "AFTER-ADD|" WS-RAW-TEXT "|" WS-DISP-CODE "|" WS-DISP-CENTS
        System.out.println("AFTER-ADD|"
            + wsSharedBlock.wsRawText.get()
            + "|" + wsDispCode.wsDispCode
            + "|" + wsDispCents.wsDispCents);

        // MOVE "99880042" TO WS-RAW-TEXT  (overlays WS-ACCT-CODE=9988, WS-CENTS=0042)
        wsSharedBlock.wsRawText.set("99880042");

        // COMPUTE WS-CENTS = WS-CENTS * 2
        wsSharedBlock.wsNumView.wsCents.set(
            wsSharedBlock.wsNumView.wsCents.get() * 2);

        // DISPLAY "AFTER-STR|" WS-RAW-TEXT "|" WS-ACCT-CODE "|" WS-CENTS
        System.out.println("AFTER-STR|"
            + wsSharedBlock.wsRawText.get()
            + "|" + wsSharedBlock.wsNumView.wsAcctCode
            + "|" + wsSharedBlock.wsNumView.wsCents);

        // STOP RUN
        return;
    }
}