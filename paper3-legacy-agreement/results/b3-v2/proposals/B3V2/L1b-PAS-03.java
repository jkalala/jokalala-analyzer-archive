public class L1bPas03 {

    public static void main(String[] args) {
        // Fixed-length string[10] equivalent: modeled as a String, but the
        // truncation semantics of the Pascal assignment are applied explicitly.
        String s10;
        String fullText;

        fullText = "JOKALALA-MIGRATION-TEST";

        // Pascal string[10] assignment truncates to 10 characters.
        // Length(S10) in Pascal returns the current (post-truncation) length.
        if (fullText.length() > 10) {
            s10 = fullText.substring(0, 10);
        } else {
            s10 = fullText;
        }

        System.out.println(s10.length() + "|[" + s10 + "]");
    }
}
