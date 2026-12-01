/**
 * Translation of Fortran program L1FOR03.
 *
 * Original semantics:
 *   - X is a REAL array of 5 elements, initialized via DATA.
 *   - Loop I = 1..5 (inclusive, step 1).
 *   - Arithmetic IF on X(I): <0 -> label 10, ==0 -> label 20, >0 -> label 30.
 *   - Each branch writes a formatted line "I|NEG" / "I|ZERO" / "I|POS"
 *     using format '(I1,A)' — integer width 1, then a character string.
 *   - GOTO 40 jumps to the loop's CONTINUE (end of iteration).
 *
 * Notes:
 *   - Fortran REAL -> Java float (per translation rules). The literal
 *     -0.0001f / 0.0001f are exactly representable as float? No — they are
 *     not exactly representable; see Section C for precision discussion.
 *   - The arithmetic IF is translated to if/else-if/else per rule 2.
 *   - The GOTO 40 statements are redundant (they jump to the loop's
 *     CONTINUE, which is the natural end of the iteration body) and are
 *     therefore elided. The DO loop becomes a standard for loop.
 *   - CONTINUE at label 40 is discarded (rule 6).
 */
public final class L1FOR03 {

    public static void main(String[] args) {
        // DIMENSION X(5) with DATA X / -3.5, 0.0, 4.2, -0.0001, 0.0001 /
        // Fortran REAL -> Java float.
        final float[] x = new float[] {
            -3.5f,
             0.0f,
             4.2f,
            -0.0001f,
             0.0001f
        };

        // DO 40 I = 1, 5  (inclusive, step 1)
        // Fortran I is 1-based; Java loop variable is 0-based index i,
        // and the printed value is (i + 1) to match Fortran's I.
        for (int i = 0; i < 5; i++) {
            final int fortranI = i + 1;   // value of Fortran I
            final float v = x[i];

            // Arithmetic IF (X(I)) 10, 20, 30
            if (v < 0.0f) {
                // label 10: WRITE(*,'(I1,A)') I, '|NEG'
                writeI1A(fortranI, "|NEG");
                // GOTO 40 -> end of iteration (elided)
            } else if (v == 0.0f) {
                // label 20: WRITE(*,'(I1,A)') I, '|ZERO'
                writeI1A(fortranI, "|ZERO");
                // GOTO 40 -> end of iteration (elided)
            } else {
                // label 30: WRITE(*,'(I1,A)') I, '|POS'
                writeI1A(fortranI, "|POS");
                // falls through to label 40 CONTINUE
            }
            // label 40: CONTINUE (no-op, discarded)
        }
    }

    /**
     * Emulates Fortran formatted WRITE with format '(I1,A)'.
     *
     * Fortran 'I1' prints the integer right-justified in a field of width 1.
     * For values 1..9 this is just the digit. For values that do not fit
     * (e.g. 10 or larger), Fortran prints asterisks ('*') filling the field.
     * Since the loop only produces 1..5, this is not exercised here, but the
     * helper preserves the intent.
     *
     * 'A' prints the character string with no padding.
     *
     * NOTE: This is a best-effort emulation of the specific format used.
     * It is NOT a general Fortran format interpreter. See Section C.
     */
    private static void writeI1A(int value, String s) {
        String field;
        if (value >= 0 && value <= 9) {
            field = Integer.toString(value);
        } else if (value < 0 && value >= -9) {
            // I1 cannot hold a minus sign plus a digit; Fortran would print '*'
            field = "*";
        } else {
            // Value does not fit in width 1 -> Fortran prints '*'
            field = "*";
        }
        System.out.println(field + s);
    }
}