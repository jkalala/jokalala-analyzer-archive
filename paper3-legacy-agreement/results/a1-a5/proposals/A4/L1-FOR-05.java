public class L1FOR05 {

    public static void main(String[] args) {
        // Fortran: INTEGER H(2) with DATA H / 4HJOKA, 4HLALA /
        // Hollerith constants are 4-character literals; represented here as String.
        String[] h = { "JOKA", "LALA" };

        // Fortran: WRITE(*,'(2A4)') H(1), H(2)
        // Format 2A4 = two A4 (4-char) fields, no separators.
        System.out.println(h[0] + h[1]);
    }
}