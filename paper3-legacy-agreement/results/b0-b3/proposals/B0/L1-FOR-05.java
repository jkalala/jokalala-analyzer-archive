public class L1FOR05 {

    public static void main(String[] args) {
        // INTEGER H(2)
        // DATA H / 4HJOKA, 4HLALA /
        // Hollerith constants 4HJOKA and 4HLALA are 4-character literals
        // packed into INTEGER storage units; represented here as A4 strings.
        String[] H = new String[2];
        H[0] = "JOKA";
        H[1] = "LALA";

        // WRITE(*,'(2A4)') H(1), H(2)
        // Format (2A4): two A4 fields written consecutively with no separator.
        System.out.printf("%4s%4s%n", H[0], H[1]);
    }
}