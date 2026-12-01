import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class L1bPas01 {

    // TDataUnion: variant record emulated with a shared 4-byte backing store.
    // Tag selects the active interpretation (1 = IntVal, 2 = Bytes).
    static class TDataUnion {
        int Tag;
        // Shared storage: 4 bytes, little-endian to match typical x86 Pascal layout.
        private final ByteBuffer store = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);

        // IntVal: LongInt (32-bit signed) view over the shared storage.
        long getIntVal() {
            return store.getInt(0) & 0xFFFFFFFFL; // unsigned 32-bit value
        }

        void setIntVal(long v) {
            store.putInt(0, (int) v);
        }

        // Bytes: array[0..3] of Byte view over the shared storage.
        int getByte(int index) {
            return store.get(index) & 0xFF;
        }

        void setByte(int index, int v) {
            store.put(index, (byte) v);
        }
    }

    public static void main(String[] args) {
        TDataUnion U = new TDataUnion();

        U.Tag = 1;
        U.setIntVal(0x41424344L);
        System.out.println(U.getByte(0) + "|" + U.getByte(1) + "|" + U.getByte(2) + "|" + U.getByte(3));

        U.setByte(0, 0x5A);
        System.out.println(U.getIntVal());
    }
}