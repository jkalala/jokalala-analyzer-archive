package legacy;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Models COMMON /BLK1/ — a 4-element REAL array shared between
 * L1FOR01 and SUB1.
 *
 * EQUIVALENCE (A(1), I(1)) means A(1..4) and I(1..4) occupy the
 * SAME 16 bytes. We model that with a ByteBuffer and typed views.
 *
 * NOTE: Fortran REAL is 4 bytes (IEEE-754 binary32); INTEGER is 4 bytes.
 * Byte order assumed little-endian (x86). If the original ran on a
 * big-endian platform, flip ByteOrder below.
 */
public final class Blk1Common {

    private static final int N = 4;
    private static final ByteBuffer BUF =
            ByteBuffer.allocate(N * 4).order(ByteOrder.LITTLE_ENDIAN);

    private Blk1Common() {}

    /** REAL view: A(i) — 1-based to match Fortran. */
    public static float getReal(int i) {
        return BUF.getFloat((i - 1) * 4);
    }

    public static void setReal(int i, float v) {
        BUF.putFloat((i - 1) * 4, v);
    }

    /** INTEGER view: I(i) — aliases the same bytes as A(i). */
    public static int getInt(int i) {
        return BUF.getInt((i - 1) * 4);
    }

    public static void setInt(int i, int v) {
        BUF.putInt((i - 1) * 4, v);
    }
}