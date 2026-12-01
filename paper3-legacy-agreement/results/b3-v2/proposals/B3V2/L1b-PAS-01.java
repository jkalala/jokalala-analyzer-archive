public class L1bPas01 {

    // Mirrors TDataUnion. The variant record is modeled as a single 32-bit
    // storage cell plus explicit byte accessors. Tag is retained for parity
    // with the Pascal discriminant but is not enforced at runtime.
    static final class TDataUnion {
        int tag;
        int intVal; // LongInt storage; byte views are derived from this cell

        // Little-endian byte extraction, matching x86 Pascal hosts.
        // NOTE: endianness is a host assumption; see proposal notes.
        int getByte(int index) {
            return (intVal >>> (8 * index)) & 0xFF;
        }

        void setByte(int index, int value) {
            int shift = 8 * index;
            int mask = 0xFF << shift;
            intVal = (intVal & ~mask) | ((value & 0xFF) << shift);
        }
    }

    public static void main(String[] args) {
        TDataUnion u = new TDataUnion();

        u.tag = 1;
        u.intVal = 0x41424344;

        System.out.println(
                u.getByte(0) + "|" +
                u.getByte(1) + "|" +
                u.getByte(2) + "|" +
                u.getByte(3));

        u.setByte(0, 0x5A);

        System.out.println(u.intVal);
    }
}
