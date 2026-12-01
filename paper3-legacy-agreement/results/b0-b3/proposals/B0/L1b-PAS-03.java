public class L1bPas03 {
    public static void main(String[] args) {
        // Pascal string[10] is a fixed-length string of max 10 characters.
        // Assignment from a longer AnsiString truncates to the declared capacity.
        String S10;
        String FullText;

        FullText = "JOKALALA-MIGRATION-TEST";
        // S10 := FullText;  -- truncate to 10 chars to emulate string[10]
        S10 = FullText.length() > 10 ? FullText.substring(0, 10) : FullText;
        System.out.println(S10.length() + "|[" + S10 + "]");
    }
}