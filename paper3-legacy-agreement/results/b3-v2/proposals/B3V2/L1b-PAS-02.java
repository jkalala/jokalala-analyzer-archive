import java.math.BigDecimal;

public class L1bPas02 {

    public static void main(String[] args) {
        int[] a = new int[6];
        int i;
        int total;
        boolean[] allowed = new boolean[65536];
        String sample;
        int matches;

        total = 0;
        for (i = 1; i <= 5; i++) {
            a[i] = i * 11;
            total = total + a[i];
        }

        for (char c = 'A'; c <= 'F'; c++) {
            allowed[c] = true;
        }
        for (char c = '0'; c <= '9'; c++) {
            allowed[c] = true;
        }

        sample = "A9Z3F0";
        matches = 0;
        for (i = 1; i <= sample.length(); i++) {
            char ch = sample.charAt(i - 1);
            if (ch < 65536 && allowed[ch]) {
                matches = matches + 1;
            }
        }

        System.out.println(total + "|" + matches);
    }
}
