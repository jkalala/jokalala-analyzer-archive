public class L1bPas04 {

    /** Mutable holder to emulate Pascal 'var' (pass-by-reference) Integer parameters. */
    static final class IntRef {
        int value;
        IntRef(int value) {
            this.value = value;
        }
    }

    static void swapAndScale(IntRef x, IntRef y, int factor) {
        int tmp = x.value;
        x.value = y.value * factor;
        y.value = tmp * factor;
    }

    public static void main(String[] args) {
        IntRef a = new IntRef(4);
        IntRef b = new IntRef(7);
        swapAndScale(a, b, 3);
        System.out.println(a.value + "|" + b.value);
    }
}