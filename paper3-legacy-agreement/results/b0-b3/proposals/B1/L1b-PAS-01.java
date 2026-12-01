public class L1bPas01 {

    // Pascal variant record (case Tag: Integer of) has no direct Java equivalent.
    // It is modelled as a single class holding both views of the same storage.
    // The Pascal code relies on the union layout: IntVal and Bytes alias the same
    // 4 bytes. On a little-endian machine, $41424344 stored as a LongInt yields
    // Bytes[0]=$44, Bytes[1]=$43, Bytes[2]=$42, Bytes[3]=$41.
    static class TDataUnion {
        int Tag;
        long IntVal;
        byte[] Bytes = new byte[4];

        // Keep the two views consistent: writing IntVal refreshes Bytes,
        // writing Bytes refreshes IntVal (little-endian byte order).
        void setIntVal(long value) {
            this.IntVal = value;
            this.Bytes[0] = (byte) (value & 0xFF);
            this.Bytes[1] = (byte) ((value >>> 8) & 0xFF);
            this.Bytes[2] = (byte) ((value >>> 16) & 0xFF);
            this.Bytes[3] = (byte) ((value >>> 24) & 0xFF);
        }

        void setByte(int index, int value) {
            this.Bytes[index] = (byte) value;
            this.IntVal = (this.Bytes[0] & 0xFFL)
                    | ((this.Bytes[1] & 0xFFL) << 8)
                    | ((this.Bytes[2] & 0xFFL) << 16)
                    | ((this.Bytes[3] & 0xFFL) << 24);
        }
    }

    public static void main(String[] args) {
        TDataUnion U = new TDataUnion();

        U.Tag = 1;
        U.setIntVal(0x41424344L);
        // Pascal WriteLn of a Byte prints its unsigned decimal value.
        System.out.println((U.Bytes[0] & 0xFF) + "|" + (U.Bytes[1] & 0xFF) + "|"
                + (U.Bytes[2] & 0xFF) + "|" + (U.Bytes[3] & 0xFF));
        U.setByte(0, 0x5A);
        System.out.println(U.IntVal);
    }
}