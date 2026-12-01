public class L1bPas03 {
    public static void main(String[] args) {
        // S10: string[10] — fixed-length Pascal string, max 10 chars
        String S10;
        // FullText: AnsiString — variable-length string
        String FullText;

        FullText = "JOKALALA-MIGRATION-TEST";
        // S10 := FullText — assignment to a string[10] truncates to 10 chars
        // (Pascal fixed-length string assignment semantics)
        if (FullText.length() > 10) {
            S10 = FullText.substring(0, 10);
        } else {
            S10 = FullText;
        }
        System.out.println(S10.length() + "|[" + S10 + "]");
    }
}