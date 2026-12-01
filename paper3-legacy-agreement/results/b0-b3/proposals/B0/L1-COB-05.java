public class L1Cob05 {

    // 01  WS-STEP             PIC 9(2) VALUE 0.
    private static int wsStep = 0;
    // 01  WS-ACC              PIC 9(5) VALUE 0.
    private static int wsAcc = 0;

    // Models the ALTER-modified target of the GO TO inside DISPATCH-GATE.
    // Initially DISPATCH-GATE does "GO TO PATH-A".
    private enum DispatchTarget { PATH_A, PATH_B }
    private static DispatchTarget dispatchTarget = DispatchTarget.PATH_A;

    public static void main(String[] args) {
        mainPara();
    }

    // MAIN-PARA.
    private static void mainPara() {
        // PERFORM VARYING WS-STEP FROM 1 BY 1 UNTIL WS-STEP > 4
        for (wsStep = 1; wsStep <= 4; wsStep++) {
            // PERFORM DISPATCH-GATE THRU DISPATCH-EXIT
            dispatchGateThruExit();
            // IF WS-STEP = 2
            if (wsStep == 2) {
                // ALTER DISPATCH-GATE TO PROCEED TO PATH-B
                dispatchTarget = DispatchTarget.PATH_B;
            }
        }
        // DISPLAY "FINAL-ACC|" WS-ACC
        System.out.println("FINAL-ACC|" + wsAcc);
        // STOP RUN.
        return;
    }

    // DISPATCH-GATE THRU DISPATCH-EXIT
    private static void dispatchGateThruExit() {
        // DISPATCH-GATE.
        // GO TO PATH-A.  (subject to ALTER)
        if (dispatchTarget == DispatchTarget.PATH_A) {
            pathA();
        } else {
            pathB();
        }
        // DISPATCH-EXIT.
        // EXIT.
    }

    // PATH-A.
    private static void pathA() {
        // ADD 10 TO WS-ACC
        wsAcc += 10;
        // DISPLAY "STEP-" WS-STEP "|A|" WS-ACC
        System.out.println("STEP-" + wsStep + "|A|" + wsAcc);
        // GO TO DISPATCH-EXIT.
        return;
    }

    // PATH-B.
    private static void pathB() {
        // ADD 100 TO WS-ACC
        wsAcc += 100;
        // DISPLAY "STEP-" WS-STEP "|B|" WS-ACC
        System.out.println("STEP-" + wsStep + "|B|" + wsAcc);
        // GO TO DISPATCH-EXIT.
        return;
    }

    // PERFORM THRU keeps ALTER inside the loop. A GO TO that leaves
    // a single-paragraph PERFORM does not return, so ALTER never runs.
}