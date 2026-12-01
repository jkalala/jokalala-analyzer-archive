public class L1bPas04 {

    // Pascal var-parameters (pass-by-reference) are emulated by passing a
    // single-element int[] holder so that mutations are visible to the caller.
    static void SwapAndScale(int[] X, int[] Y, int Factor) {
        int Tmp;
        Tmp = X[0];
        X[0] = Y[0] * Factor;
        Y[0] = Tmp * Factor;
    }

    public static void main(String[] args) {
        int[] A = new int[1];
        int[] B = new int[1];
        A[0] = 4;
        B[0] = 7;
        SwapAndScale(A, B, 3);
        System.out.println(A[0] + "|" + B[0]);
    }
}