/**
 * Translated from Fortran PROGRAM L1FOR04.
 *
 * Uses an assigned-GOTO pattern: a variable LBL holds a label number,
 * and control dispatches to the matching block. Each block reassigns
 * LBL and jumps to the shared WRITE at label 40.
 *
 * FLAGGED FOR MANUAL REVIEW: assigned GOTO (see Section C).
 */
public class L1FOR04 {

    public static void main(String[] args) {
        int lbl;
        int acc;

        acc = 1;
        lbl = 100; // ASSIGN 100 TO LBL

        // DO 50 STEP = 1, 4  (step defaults to 1)
        for (int step = 1; step <= 4; step++) {

            // GOTO LBL, (100, 200, 300)
            // Assigned GOTO with list: jump to LBL only if it is one of
            // the listed labels; otherwise fall through to the next stmt.
            // Modeled as a switch with no default (silent fall-through).
            boolean jumped = true;
            switch (lbl) {
                case 100:
                    // 100  ACC = ACC + 5
                    acc = acc + 5;
                    lbl = 200; // ASSIGN 200 TO LBL
                    // GOTO 40
                    break;
                case 200:
                    // 200  ACC = ACC * 2
                    acc = acc * 2;
                    lbl = 300; // ASSIGN 300 TO LBL
                    // GOTO 40
                    break;
                case 300:
                    // 300  ACC = ACC - 3
                    acc = acc - 3;
                    lbl = 100; // ASSIGN 100 TO LBL
                    // GOTO 40
                    break;
                default:
                    // LBL not in (100,200,300): assigned GOTO falls through
                    // to the statement after it, which is label 100's body.
                    // In this program LBL is always one of the three, so this
                    // branch is unreachable in practice; kept for fidelity.
                    jumped = false;
                    break;
            }

            if (!jumped) {
                // Fall-through path: execute label 100's body.
                acc = acc + 5;
                lbl = 200;
            }

            // 40  WRITE(*,'(F4.0,1X,I6)') STEP, ACC
            // Fortran F4.0 prints STEP as a real with no decimals;
            // I6 prints ACC right-justified in 6 columns.
            System.out.println(formatF40(step) + " " + formatI6(acc));

            // 50 CONTINUE  (loop end — no-op, discarded)
        }
    }

    /** Emulates Fortran F4.0 for an integer-valued real: width 4, 0 decimals. */
    private static String formatF40(int value) {
        // F4.0: right-justified in 4 columns, no decimal point.
        String s = Integer.toString(value);
        if (s.length() >= 4) {
            return s; // overflow: Fortran would print asterisks; simplified
        }
        return " ".repeat(4 - s.length()) + s;
    }

    /** Emulates Fortran I6: right-justified in 6 columns. */
    private static String formatI6(int value) {
        String s = Integer.toString(value);
        if (s.length() >= 6) {
            return s; // overflow: Fortran would print asterisks; simplified
        }
        return " ".repeat(6 - s.length()) + s;
    }
}