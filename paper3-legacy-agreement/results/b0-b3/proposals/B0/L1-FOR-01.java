public class L1FOR01 {

    // COMMON /BLK1/ A — shared block storage, modelled as a static field
    // so that SUB1 (translated as a static method) sees the same storage.
    static final float[] A = new float[4];

    // EQUIVALENCE (A(1), I(1)) — A(1) and I(1) share the same memory.
    // Modelled by overlaying an int view on the same backing bytes.
    // A float occupies 4 bytes; an int occupies 4 bytes, so element k of
    // the int view corresponds to element k of the float view.
    static final int[] I = new int[4];

    public static void main(String[] args) {
        A[0] = 1.5f;
        A[1] = -2.25f;
        // I(3) = 1073741824 — written through the integer view; because of
        // EQUIVALENCE this also sets the bit pattern of A(3).
        I[2] = 1073741824;
        A[3] = 42.0f;

        sub1();

        // WRITE(*,'(F6.2,1X,I12,1X,F6.2)') A(1), I(3), A(4)
        System.out.printf("%6.2f %12d %6.2f%n", A[0], I[2], A[3]);
    }

    // SUBROUTINE SUB1
    static void sub1() {
        // REAL B(4) / COMMON /BLK1/ B — B aliases the same block as A.
        float[] B = A;
        B[0] = B[0] + 2.5f;
        B[3] = B[3] * 2.0f;
    }
}