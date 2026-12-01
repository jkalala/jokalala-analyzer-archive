package legacy;

/**
 * Reproduces the storage-aliasing intent of a Fortran EQUIVALENCE between
 * a REAL array and an INTEGER array that share the same 4-byte cells.
 *
 * NOTE: This is a best-effort model of the aliasing. It does NOT claim to
 * reproduce every Fortran implementation's byte layout or endianness.
 */
final class EquivalenceCell {
    private int rawBits;

    EquivalenceCell() {
        this.rawBits = 0;
    }

    float getFloat() {
        return Float.intBitsToFloat(rawBits);
    }

    void setFloat(float value) {
        this.rawBits = Float.floatToRawIntBits(value);
    }

    int getInt() {
        return rawBits;
    }

    void setInt(int value) {
        this.rawBits = value;
    }
}
