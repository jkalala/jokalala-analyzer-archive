package jakarta.legacy;

/**
 * Translation of Fortran PROGRAM L1FOR05.
 *
 * Original:
 *   INTEGER H(2)
 *   DATA H / 4HJOKA, 4HLALA /
 *   WRITE(*,'(2A4)') H(1), H(2)
 *
 * Notes:
 *  - H is declared INTEGER but initialized with Hollerith constants
 *    (4HJOKA, 4HLALA). These are 4-character literals packed into the
 *    integer storage. The only use is in a WRITE with format (2A4),
 *    which reinterprets the storage as two 4-character strings.
 *  - We model H as String[] of fixed width 4, which preserves the
 *    observable output intent.
 */
public final class L1FOR05 {

    public static void main(String[] args) {
        // DATA H / 4HJOKA, 4HLALA /
        // Hollerith 4Hxxx -> 4-character fixed-width string.
        String[] h = new String[] { "JOKA", "LALA" };

        // WRITE(*,'(2A4)') H(1), H(2)
        // Format (2A4): two A4 fields, no separator, no leading blank.
        // Fortran A4 with exact-width data emits the 4 chars verbatim.
        StringBuilder sb = new StringBuilder();
        sb.append(padA(h[0], 4));
        sb.append(padA(h[1], 4));
        System.out.println(sb.toString());
    }

    /**
     * Emulates Fortran A{w} edit descriptor for a character value:
     * right-justified in a field of width w, blank-padded on the left
     * if shorter; truncated on the right if longer.
     */
    private static String padA(String s, int w) {
        if (s == null) {
            s = "";
        }
        if (s.length() >= w) {
            return s.substring(0, w);
        }
        StringBuilder b = new StringBuilder(w);
        for (int i = s.length(); i < w; i++) {
            b.append(' ');
        }
        b.append(s);
        return b.toString();
    }

    private L1FOR05() {
    }
}