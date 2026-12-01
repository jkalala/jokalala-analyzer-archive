public class L1FOR02 {

    public static void main(String[] args) {
        // Fortran: TOTAL = 0.0  (REAL -> float; see Section C for precision note)
        float total = 0.0f;

        // Fortran: DO 10 K = 1, 7
        // ITEM and VAL are declared outside the loop because Fortran (without
        // IMPLICIT NONE) implicitly declares them at program scope, and ITEM is
        // referenced after the loop in the WRITE statement.
        int item = 0;
        float val = 0.0f;

        for (int k = 1; k <= 7; k++) {
            // Fortran integer division: K / 2 truncates toward zero.
            item = k / 2;

            // Fortran: K / 2.0 -> real division (K promoted to REAL).
            val = k / 2.0f;

            total = total + item + val;

            // 10 CONTINUE -> no-op label target, discarded.
        }

        // Fortran: WRITE(*,'(I4,1X,F8.3)') ITEM, TOTAL
        // I4 = right-justified integer in width 4; 1X = one space;
        // F8.3 = fixed-point, width 8, 3 decimals.
        System.out.println(String.format("%4d %8.3f", item, total));
    }
}