public class L1bPas04 {

    // Pascal var parameters (X, Y) are emulated with a mutable holder so that
    // the procedure can write back to the caller's variables.
    static final class IntRef {
        int value;
        IntRef(int value) {
            this.value = value;
        }
    }

    static void SwapAndScale(IntRef X, IntRef Y, int Factor) {
        int Tmp;
        Tmp = X.value;
        X.value = Y.value * Factor;
        Y.value = Tmp * Factor;
    }

    public static void main(String[] args) {
        IntRef A = new IntRef(0);
        IntRef B = new IntRef(0);
        A.value = 4;
        B.value = 7;
        SwapAndScale(A, B, 3);
        System.out.println(A.value + "|" + B.value);
    }
}