public class L1FOR05 {

    public static void main(String[] args) {
        // INTEGER H(2) with DATA H / 4HJOKA, 4HLALA /
        // Hollerith 4H constants map to fixed 4-character Strings.
        String[] h = new String[] { "JOKA", "LALA" };

        // WRITE(*,'(2A4)') H(1), H(2)
        // Format 2A4: two A4 (character width 4) fields, no separators.
        System.out.println(h[0] + h[1]);
    }
}
