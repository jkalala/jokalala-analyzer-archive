public class L1FOR05 {

    public static void main(String[] args) {
        // INTEGER H(2) with DATA H / 4HJOKA, 4HLALA /
        // Hollerith 4H literals -> 4-character strings.
        // NOTE: Fortran arrays are 1-based; Java arrays are 0-based.
        // H(1) -> h[0], H(2) -> h[1].
        String[] h = { "JOKA", "LALA" };

        // WRITE(*,'(2A4)') H(1), H(2)
        // 2A4 = two A4 (character, width 4) edit descriptors, no separator.
        // Fortran A4 of a 4-char string emits exactly the 4 chars, concatenated.
        System.out.println(h[0] + h[1]);
    }
}