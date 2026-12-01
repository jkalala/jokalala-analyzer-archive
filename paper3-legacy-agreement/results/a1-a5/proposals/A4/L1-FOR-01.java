package legacy;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Models a Fortran COMMON block / EQUIVALENCE overlay.
 *
 * REVIEW REQUIRED: This is an approximation of Fortran storage association.
 * It assumes 4-byte REAL (IEEE-754 single) and 4-byte INTEGER, little-endian
 * byte order. It does NOT reproduce every Fortran aliasing rule (e.g. writing
 * one view and reading another is technically undefined in Fortran too, but
 * real compilers permit it). Confirm byte order and REAL size against the
 * original compiler before relying on this.
 */
public final class Blk1Overlay {

    // 4 REALs = 4 INTEGERs = 16 bytes of shared storage.
    private static final int ELEMENT_BYTES = 4;
    private static final int ELEMENT_COUNT = 4;

    private final ByteBuffer storage =
            ByteBuffer.allocate(ELEMENT_BYTES * ELEMENT_COUNT)
                      .order(ByteOrder.LITTLE_ENDIAN);

    /** REAL view: A(i) / B(i), 1-based to match Fortran indexing. */
    public float getReal(int fortranIndex1Based) {
        return storage.getFloat(offset(fortranIndex1Based));
    }

    public void setReal(int fortranIndex1Based, float value) {
        storage.putFloat(offset(fortranIndex1Based), value);
    }

    /** INTEGER view: I(i), 1-based to match Fortran indexing. */
    public int getInt(int fortranIndex1Based) {
        return storage.getInt(offset(fortranIndex1Based));
    }

    public void setInt(int fortranIndex1Based, int value) {
        storage.putInt(offset(fortranIndex1Based), value);
    }

    private static int offset(int fortranIndex1Based) {
        return (fortranIndex1Based - 1) * ELEMENT_BYTES;
    }
}