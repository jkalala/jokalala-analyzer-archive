public class L1bPas03 {
    public static void main(String[] args) {
        String s10;
        String fullText;

        fullText = "JOKALALA-MIGRATION-TEST";
        s10 = fullText.substring(0, Math.min(10, fullText.length()));
        System.out.println(s10.length() + "|[" + s10 + "]");
    }
}