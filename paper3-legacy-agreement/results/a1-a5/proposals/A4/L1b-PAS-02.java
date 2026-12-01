public class L1bPas02 {

    public static void main(String[] args) {
        int[] a = new int[6]; // Pascal array[1..5]; index 0 unused to preserve 1-based indexing
        int i;
        int total = 0;

        for (i = 1; i <= 5; i++) {
            a[i] = i * 11;
            total = total + a[i];
        }

        String allowed = "ABCDEF0123456789"; // Pascal set ['A'..'F', '0'..'9']
        String sample = "A9Z3F0";
        int matches = 0;

        for (i = 1; i <= sample.length(); i++) {
            char ch = sample.charAt(i - 1); // Pascal 1-based string index → Java 0-based
            if (allowed.indexOf(ch) >= 0) {
                matches++;
            }
        }

        System.out.println(total + "|" + matches);
    }
}