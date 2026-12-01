public class L1bPas04 {

    /**
     * Proposal translation of the Pascal procedure SwapAndScale.
     *
     * The Pascal parameters X and Y are declared as `var` (by-reference),
     * so the Java translation uses a small mutable holder to preserve the
     * call-by-reference semantics of the original signature.
     *
     * NOTE: This is a review proposal only. Behavioral equivalence with the
     * original Pascal program is not claimed.
     */
    private static final class IntRef {
        int value;

        IntRef(int value) {
            this.value = value;
        }
    }

    private static void swapAndScale(IntRef x, IntRef y, int factor) {
        int tmp;
        tmp = x.value;
        x.value = y.value * factor;
        y.value = tmp * factor;
    }

    public static void main(String[] args) {
        IntRef a = new IntRef(0);
        IntRef b = new IntRef(0);

        a.value = 4;
        b.value = 7;

        swapAndScale(a, b, 3);

        System.out.println(a.value + "|" + b.value);
    }
}
