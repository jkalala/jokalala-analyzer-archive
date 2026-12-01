public class L1bPas02 {
    public static void main(String[] args) {
        // type TIntArr = array[1..5] of Integer;
        // Pascal arrays are 1-based; Java arrays are 0-based.
        // We allocate 6 elements and use indices 1..5 to preserve the original indexing.
        int[] A = new int[6];
        int I, Total;
        // Allowed: set of Char; represented as a boolean lookup over the char range.
        boolean[] Allowed = new boolean[65536];
        String Sample;
        int Matches;

        Total = 0;
        for (I = 1; I <= 5; I++) {
            A[I] = I * 11;
            Total = Total + A[I];
        }

        // Allowed := ['A'..'F', '0'..'9'];
        for (char c = 'A'; c <= 'F'; c++) {
            Allowed[c] = true;
        }
        for (char c = '0'; c <= '9'; c++) {
            Allowed[c] = true;
        }

        Sample = "A9Z3F0";
        Matches = 0;
        // for I := 1 to Length(Sample) do
        // Pascal strings are 1-based; Java strings are 0-based.
        for (I = 1; I <= Sample.length(); I++) {
            // if Sample[I] in Allowed then
            if (Allowed[Sample.charAt(I - 1)]) {
                // Inc(Matches);
                Matches++;
            }
        }

        // WriteLn(Total, '|', Matches);
        System.out.println(Total + "|" + Matches);
    }
}