public class L1bPas01 {

    // Models the Pascal variant record TDataUnion: IntVal and Bytes share
    // the same 4 bytes of storage. Backed by a single int; byte access
    // uses little-endian layout to match the original x86 Pascal behavior.
    static class TDataUnion {
        // Tag field of the variant record (1 = IntVal active, 2 = Bytes active)
        int Tag;

        // Shared 4-byte storage
        private int storage;

        // Variant 1: IntVal (LongInt)
        void setIntVal(int v) {
            this.storage = v;
        }

        int getIntVal() {
            return this.storage;
        }

        // Variant 2: Bytes[0..3] — little-endian view of the shared storage
        int getByte(int index) {
            return (this.storage >>> (8 * index)) & 0xFF;
        }

        void setByte(int index, int value) {
            int shift = 8 * index;
            int mask = 0xFF << shift;
            this.storage = (this.storage & ~mask) | ((value & 0xFF) << shift);
        }
    }

    public static void main(String[] args) {
        TDataUnion U = new TDataUnion();

        U.Tag = 1;
        U.setIntVal(0x41424344);
        System.out.println(U.getByte(0) + "|" + U.getByte(1) + "|" + U.getByte(2) + "|" + U.getByte(3));
        U.setByte(0, 0x5A);
        System.out.println(U.getIntVal());
    }
}