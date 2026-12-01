public class L1FOR02 {

    public static void main(String[] args) {
        // Parser warning: IMPLICIT NONE not declared.
        // Under Fortran implicit typing: I-N => INTEGER, others => REAL.
        //   TOTAL, VAL  -> REAL    -> float (see Section C precision note)
        //   K, ITEM     -> INTEGER -> int
        float total = 0.0f;

        // DO 10 K = 1, 7  -> inclusive 1..7, step 1
        // After the loop, Fortran leaves K = 8 (end + step); not used here.
        int item = 0; // declared outside so it is visible after the loop (Fortran scope)
        for (int k = 1; k <= 7; k++) {
            // ITEM = K / 2  -> integer division (both operands INTEGER)
            item = k / 2;

            // VAL = K / 2.0 -> real division (2.0 is REAL)
            float val = k / 2.0f;

            total = total + item + val;
        }

        // WRITE(*,'(I4,1X,F8.3)') ITEM, TOTAL
        // Formatted output: I4 (right-justified int, width 4),
        // 1X (one space), F8.3 (fixed, width 8, 3 decimals).
        // Java has no direct equivalent; approximated with printf.
        System.out.printf("%4d %8.3f%n", item, total);
    }
}