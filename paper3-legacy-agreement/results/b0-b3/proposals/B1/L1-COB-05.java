public class L1Cob05 {

    // ------------------------------------------------------------------
    // Working-Storage: one shared buffer for the 01-level record area.
    // WS-STEP PIC 9(2)  -> offset 0, length 2
    // WS-ACC  PIC 9(5)  -> offset 2, length 5
    // ------------------------------------------------------------------
    private static final class WorkingStorage {
        private final byte[] buffer = new byte[7];
        public final CobolInteger wsStep = new CobolInteger(buffer, 0, 2);
        public final CobolInteger wsAcc  = new CobolInteger(buffer, 2, 5);
    }

    // ------------------------------------------------------------------
    // ALTER target state. COBOL's ALTER rewrites the GO TO in
    // DISPATCH-GATE so that it proceeds to a different paragraph.
    // We model the "current target of DISPATCH-GATE's GO TO" as an enum.
    // ------------------------------------------------------------------
    private enum DispatchTarget { PATH_A, PATH_B }

    public static void main(String[] args) {
        WorkingStorage ws = new WorkingStorage();
        ws.wsStep.set(0);
        ws.wsAcc.set(0);

        // Initial state: DISPATCH-GATE's GO TO PATH-A.
        DispatchTarget dispatchTarget = DispatchTarget.PATH_A;

        // PERFORM VARYING WS-STEP FROM 1 BY 1 UNTIL WS-STEP > 4
        // Loop variable is the actual COBOL variable wsStep.
        for (ws.wsStep.set(1); ws.wsStep.get() <= 4; ws.wsStep.increment(1)) {

            // PERFORM DISPATCH-GATE THRU DISPATCH-EXIT
            // The THRU range is [DISPATCH-GATE .. DISPATCH-EXIT]. Execution
            // enters at DISPATCH-GATE, which GO TOs to the current ALTER
            // target, which in turn GO TOs DISPATCH-EXIT. We model this as
            // a small state machine that faithfully reproduces the
            // paragraph-entry / GO TO / EXIT flow.
            runDispatchGateThruExit(ws, dispatchTarget);

            // IF WS-STEP = 2  ALTER DISPATCH-GATE TO PROCEED TO PATH-B
            if (ws.wsStep.get() == 2) {
                dispatchTarget = DispatchTarget.PATH_B;
            }
        }

        System.out.println("FINAL-ACC|" + ws.wsAcc);
    }

    /**
     * Faithful model of:
     *   DISPATCH-GATE.  GO TO PATH-A.        (target mutable via ALTER)
     *   PATH-A.        ADD 10 ... GO TO DISPATCH-EXIT.
     *   PATH-B.        ADD 100 ... GO TO DISPATCH-EXIT.
     *   DISPATCH-EXIT. EXIT.
     *
     * Note: the original COBOL comment claims ALTER never runs because a
     * GO TO that leaves a single-paragraph PERFORM does not return. That
     * is only true for a plain PERFORM of a single paragraph. Here the
     * PERFORM is a THRU range ending at DISPATCH-EXIT, and every GO TO
     * lands inside that range, so control does return to the caller and
     * the ALTER on WS-STEP = 2 does take effect. We preserve the actual
     * runtime behavior of the THRU form.
     */
    private static void runDispatchGateThruExit(WorkingStorage ws, DispatchTarget target) {
        // DISPATCH-GATE: GO TO <current ALTER target>
        switch (target) {
            case PATH_A -> {
                // PATH-A
                ws.wsAcc.set(ws.wsAcc.get() + 10);
                System.out.println("STEP-" + ws.wsStep + "|A|" + ws.wsAcc);
                // GO TO DISPATCH-EXIT -> falls through to exit
            }
            case PATH_B -> {
                // PATH-B
                ws.wsAcc.set(ws.wsAcc.get() + 100);
                System.out.println("STEP-" + ws.wsStep + "|B|" + ws.wsAcc);
                // GO TO DISPATCH-EXIT -> falls through to exit
            }
        }
        // DISPATCH-EXIT: EXIT (no-op; returns to PERFORM caller)
    }
}