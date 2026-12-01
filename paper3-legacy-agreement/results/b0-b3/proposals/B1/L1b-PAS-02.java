public class L1bPas02 {

    public static void main(String[] args) {
        // type TIntArr = array[1..5] of Integer;  (mapped to int[5], 0-based)
        int[] A = new int[5];
        int I;
        int Total;
        // Allowed: set of Char  -> represented by range checks below
        String Sample;
        int Matches;

        Total = 0;
        for (I = 1; I <= 5; I++) {
            A[I - 1] = I * 11;
            Total = Total + A[I - 1];
        }

        // Allowed := ['A'..'F', '0'..'9'];
        // (set of Char with ranges — membership tested inline in the loop below)

        Sample = "A9Z3F0";
        Matches = 0;
        for (I = 1; I <= Sample.length(); I++) {
            char c = Sample.charAt(I - 1);
            // if Sample[I] in Allowed then Inc(Matches);
            if ((c >= 'A' && c <= 'F') || (c >= '0' && c <= '9')) {
                Matches++;
            }
        }

        System.out.println(Total + "|" + Matches);
    }
}