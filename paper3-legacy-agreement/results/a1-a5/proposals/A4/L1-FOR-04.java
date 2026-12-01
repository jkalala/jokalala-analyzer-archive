package legacy.l1for04;

/**
 * Translation of FORTRAN program L1FOR04.
 *
 * <p>Original control flow uses an ASSIGNed label variable (LBL) and an
 * assigned-GOTO dispatch {@code GOTO LBL, (100, 200, 300)}. Java has no
 * assigned-GOTO construct, so the label variable is modeled as an int
 * "label id" and dispatched via a switch. This is a best-effort
 * approximation; see migration notes.
 *
 * <p>This translation is a review proposal and is not asserted to be
 * behaviorally equivalent to the original Fortran.
 */
public final class L1For04 {

    // Label identifiers corresponding to the Fortran statement labels.
    private static final int LBL_100 = 100;
    private static final int LBL_200 = 200;
    private static final int LBL_300 = 300;

    private L1For04() {
        // utility class
    }

    public static void main(String[] args) {
        int lbl;
        int acc;

        acc = 1;

        // ASSIGN 100 TO LBL
        lbl = LBL_100;

        // DO 50 STEP = 1, 4
        // Fortran DO loop: STEP takes 1,2,3,4. After the loop STEP is
        // implementation-defined (typically 5). We use a standard for-loop.
        for (int step = 1; step <= 4; step++) {

            // Assigned GOTO: GOTO LBL, (100, 200, 300)
            // Dispatch on the current label id. The Fortran assigned-GOTO
            // list here is (100, 200, 300); the assigned value is always one
            // of these. A switch with no default mirrors "no matching label".
            switch (lbl) {
                case LBL_100:
                    // 100  ACC = ACC + 5
                    acc = acc + 5;
                    // ASSIGN 200 TO LBL
                    lbl = LBL_200;
                    // GOTO 40  -> fall through to the WRITE below
                    break;
                case LBL_200:
                    // 200  ACC = ACC * 2
                    acc = acc * 2;
                    // ASSIGN 300 TO LBL
                    lbl = LBL_300;
                    // GOTO 40  -> fall through to the WRITE below
                    break;
                case LBL_300:
                    // 300  ACC = ACC - 3
                    acc = acc - 3;
                    // ASSIGN 100 TO LBL
                    lbl = LBL_100;
                    // falls through to 40 (WRITE) below
                    break;
                default:
                    // No matching label: Fortran assigned-GOTO with an
                    // out-of-list value is undefined; we intentionally do
                    // nothing here rather than throw.
                    break;
            }

            // 40  WRITE(*,'(F4.0,1X,I6)') STEP, ACC
            // Formatted output: F4.0 for STEP, one space, I6 for ACC.
            // Reproduced with String.format to approximate the field widths.
            System.out.println(String.format("%4.0f %6d", (double) step, acc));

            // 50 CONTINUE  -> end of DO loop body (no-op)
        }
    }
}