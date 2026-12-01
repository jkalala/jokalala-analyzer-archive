package legacy;

/**
 * Models COMMON /BLK1/ — shared between PROGRAM L1FOR01 and SUBROUTINE SUB1.
 *
 * The Fortran source declares:
 *   COMMON /BLK1/ A     (in main, REAL A(4))
 *   COMMON /BLK1/ B     (in SUB1, REAL B(4))
 *   EQUIVALENCE (A(1), I(1))   (in main, INTEGER I(4))
 *
 * The EQUIVALENCE aliases the REAL array A with the INTEGER array I at the
 * same storage. We model this with a single int[4] backing store:
 *   - REAL view:  Float.intBitsToFloat(bits[k])
 *   - INTEGER view: bits[k] directly
 *
 * NOTE: This is a best-effort bit-level model. Fortran EQUIVALENCE semantics
 * (storage association) are not fully expressible in Java; see Section C.
 */
public final class Blk1Common {

    /** Raw 32-bit storage shared by the REAL and INTEGER views. */
    private static final int[] BITS = new int[4];

    private Blk1Common() {}

    // ---- REAL view (A in main, B in SUB1) ----

    public static float getReal(int index1Based) {
        return Float.intBitsToFloat(BITS[index1Based - 1]);
    }

    public static void setReal(int index1Based, float value) {
        BITS[index1Based - 1] = Float.floatToRawIntBits(value);
    }

    // ---- INTEGER view (I in main) ----

    public static int getInt(int index1Based) {
        return BITS[index1Based - 1];
    }

    public static void setInt(int index1Based, int value) {
        BITS[index1Based - 1] = value;
    }
}