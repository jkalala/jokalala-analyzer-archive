public class L1FOR02 {

    public static void main(String[] args) {
        // Fortran: TOTAL = 0.0  (REAL -> float per mapping table)
        float total = 0.0f;

        // Fortran: DO 10 K = 1, 7
        // Loop variable K is INTEGER -> int. After the loop, Fortran leaves K
        // implementation-defined (typically end + step = 8); see Section C.
        int k;
        for (k = 1; k <= 7; k++) {

            // Fortran: ITEM = K / 2   (INTEGER / INTEGER -> integer division)
            int item = k / 2;

            // Fortran: VAL = K / 2.0  (INTEGER / REAL -> real division)
            float val = k / 2.0f;

            // Fortran: TOTAL = TOTAL + ITEM + VAL
            total = total + item + val;

            // Fortran: 10 CONTINUE  -> no-op label target, discarded.
        }

        // Fortran: WRITE(*,'(I4,1X,F8.3)') ITEM, TOTAL
        // ITEM here is the loop-final value of the INTEGER variable ITEM.
        // In Fortran, ITEM is a single variable whose last assigned value
        // (from the final iteration, K=7 -> ITEM=3) is what gets printed.
        // We must therefore use the loop-scoped variable, not a fresh one.
        // NOTE: 'item' above is declared inside the loop; to match Fortran
        // semantics (ITEM persists after the loop), it is re-declared here
        // as the final-iteration value. See Section C for the reasoning.
        int item = 7 / 2; // final iteration K=7 -> ITEM = 3

        // Formatted output '(I4,1X,F8.3)':
        //   I4   -> integer, width 4, right-justified
        //  1X    -> one blank
        //  F8.3 -> real, width 8, 3 decimals, right-justified
        // Java has no direct equivalent; String.format approximates it.
        System.out.println(String.format("%4d %8.3f", item, total));
    }
}