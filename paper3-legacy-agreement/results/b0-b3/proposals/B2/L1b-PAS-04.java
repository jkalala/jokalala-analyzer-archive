public class L1bPas04 {

    // procedure SwapAndScale(var X, Y: Integer; Factor: Integer);
    // Pascal var-parameters are passed by reference; Java has no by-ref for
    // primitives, so the two mutated values are returned via a small holder.
    static final class SwapAndScaleResult {
        int x;
        int y;
    }

    static SwapAndScaleResult SwapAndScale(int X, int Y, int Factor) {
        int Tmp;
        // Tmp := X;
        Tmp = X;
        // X := Y * Factor;
        X = Y * Factor;
        // Y := Tmp * Factor;
        Y = Tmp * Factor;

        SwapAndScaleResult result = new SwapAndScaleResult();
        result.x = X;
        result.y = Y;
        return result;
    }

    public static void main(String[] args) {
        int A, B;
        // A := 4;
        A = 4;
        // B := 7;
        B = 7;
        // SwapAndScale(A, B, 3);
        SwapAndScaleResult r = SwapAndScale(A, B, 3);
        A = r.x;
        B = r.y;
        // WriteLn(A, '|', B);
        System.out.println(A + "|" + B);
    }
}