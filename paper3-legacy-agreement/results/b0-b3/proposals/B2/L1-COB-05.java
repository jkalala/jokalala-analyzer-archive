/**
 * Translated from COBOL program L1-COB-05.
 *
 * WARNING: This program uses the COBOL ALTER statement, which mutates the
 * target of a GO TO at runtime. ALTER has no direct Java equivalent and is
 * modeled here with an explicit mutable dispatch state. This translation
 * preserves the *observed* control flow of the original program but is NOT
 * a general-purpose ALTER emulation. Human review is required.
 */
public class L1Cob05 {

    // ------------------------------------------------------------------
    // Working-storage records (buffer-backed flyweight views)
    // ------------------------------------------------------------------
    private static final class WsStep {
        private final byte[] buffer = new byte[2];
        public final CobolInteger wsStep = new CobolInteger(buffer, 0, 2);
    }

    private static final class WsAcc {
        private final byte[] buffer = new byte[5];
        public final CobolInteger wsAcc = new CobolInteger(buffer, 0, 5);
    }

    // ------------------------------------------------------------------
    // ALTER dispatch state.
    //
    // In the COBOL source, DISPATCH-GATE initially does "GO TO PATH-A".
    // When WS-STEP = 2, ALTER rewrites that GO TO to target PATH-B.
    // We model the mutable GO TO target with an enum.
    // ------------------------------------------------------------------
    private enum DispatchTarget { PATH_A, PATH_B }

    private static DispatchTarget dispatchGateTarget = DispatchTarget.PATH_A;

    public static void main(String[] args) {
        WsStep wsStep = new WsStep();
        WsAcc wsAcc = new WsAcc();

        wsStep.wsStep.set(0);
        wsAcc.wsAcc.set(0);

        // PERFORM VARYING WS-STEP FROM 1 BY 1 UNTIL WS-STEP > 4
        //   PERFORM DISPATCH-GATE THRU DISPATCH-EXIT
        //   IF WS-STEP = 2 ALTER DISPATCH-GATE TO PROCEED TO PATH-B
        // END-PERFORM
        for (wsStep.wsStep.set(1);
             wsStep.wsStep.get() <= 4;
             wsStep.wsStep.increment(1)) {

            // PERFORM DISPATCH-GATE THRU DISPATCH-EXIT
            // (a single in-line invocation of the paragraph range)
            performDispatchGateThruExit(wsStep, wsAcc);

            // IF WS-STEP = 2 ALTER DISPATCH-GATE TO PROCEED TO PATH-B
            if (wsStep.wsStep.get() == 2) {
                dispatchGateTarget = DispatchTarget.PATH_B;
            }
        }

        System.out.println("FINAL-ACC|" + wsAcc.wsAcc);
    }

    /**
     * Models "PERFORM DISPATCH-GATE THRU DISPATCH-EXIT".
     *
     * DISPATCH-GATE performs a GO TO whose target is controlled by ALTER.
     * PATH-A / PATH-B each end with "GO TO DISPATCH-EXIT", which terminates
     * the THRU range and returns control to the caller.
     */
    private static void performDispatchGateThruExit(WsStep wsStep, WsAcc wsAcc) {
        // DISPATCH-GATE: GO TO <altered target>
        switch (dispatchGateTarget) {
            case PATH_A -> pathA(wsStep, wsAcc);
            case PATH_B -> pathB(wsStep, wsAcc);
        }
        // DISPATCH-EXIT: EXIT. (falls through to return)
    }

    // PATH-A: ADD 10 TO WS-ACC; DISPLAY; GO TO DISPATCH-EXIT
    private static void pathA(WsStep wsStep, WsAcc wsAcc) {
        wsAcc.wsAcc.set(wsAcc.wsAcc.get() + 10);
        System.out.println("STEP-" + wsStep.wsStep + "|A|" + wsAcc.wsAcc);
        // GO TO DISPATCH-EXIT — handled by caller (THRU range end)
    }

    // PATH-B: ADD 100 TO WS-ACC; DISPLAY; GO TO DISPATCH-EXIT
    private static void pathB(WsStep wsStep, WsAcc wsAcc) {
        wsAcc.wsAcc.set(wsAcc.wsAcc.get() + 100);
        System.out.println("STEP-" + wsStep.wsStep + "|B|" + wsAcc.wsAcc);
        // GO TO DISPATCH-EXIT — handled by caller (THRU range end)
    }
}