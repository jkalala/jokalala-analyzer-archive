public class L1FOR02 {

    public static void main(String[] args) {
        // TOTAL = 0.0  (Fortran REAL -> Java double; see Section C on precision)
        double total = 0.0;

        // ITEM is assigned inside the loop but referenced after it.
        // Fortran INTEGER -> Java int. Declared here so it is in scope after the loop.
        int item = 0;

        // DO 10 K = 1, 7  -> inclusive bounds, step 1
        for (int k = 1; k <= 7; k++) {
            // ITEM = K / 2  (integer division in Fortran)
            item = k / 2;

            // VAL = K / 2.0  (real division)
            double val = k / 2.0;

            // TOTAL = TOTAL + ITEM + VAL
            total = total + item + val;

            // 10 CONTINUE -> no-op label target, discarded
        }

        // WRITE(*,'(I4,1X,F8.3)') ITEM, TOTAL
        // Fortran formatted output: I4 (right-justified int in width 4),
        // 1X (one space), F8.3 (fixed-point, 3 decimals, width 8).
        // Reproduced with String.format; see Section C for formatting caveats.
        System.out.println(String.format("%4d %8.3f", item, total));
    }
}
