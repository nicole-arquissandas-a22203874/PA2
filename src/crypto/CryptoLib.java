package crypto;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.*;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

public final class CryptoLib {
    private CryptoLib() {
    }

    // RND-aes-256/GCM
    private static final int GCM_IV = 12, GCM_TAG = 128;

    public static String encryptRND(byte[] key, String pt) {
        try {
            byte[] iv = new byte[GCM_IV];
            new SecureRandom().nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG, iv));
            byte[] ct = c.doFinal(pt.getBytes(StandardCharsets.UTF_8));
            byte[] out = new byte[GCM_IV + ct.length];
            System.arraycopy(iv, 0, out, 0, GCM_IV);
            System.arraycopy(ct, 0, out, GCM_IV, ct.length);
            return hex(out);
        } catch (Exception e) {
            throw new RuntimeException("RND enc", e);
        }
    }

    public static String decryptRND(byte[] key, String h) {
        try {
            byte[] d = unhex(h), iv = Arrays.copyOfRange(d, 0, GCM_IV), ct = Arrays.copyOfRange(d, GCM_IV, d.length);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG, iv));
            return new String(c.doFinal(ct), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException("RND dec", e);
        }
    }

    // DEt-aes-256/CTR
    public static String encryptDET(byte[] key, String pt) {
        try {
            byte[] iv = Arrays.copyOfRange(sha256(key), 0, 16);
            Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return hex(c.doFinal(pt.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new RuntimeException("DET enc", e);
        }
    }

    public static String decryptDET(byte[] key, String h) {
        try {
            byte[] iv = Arrays.copyOfRange(sha256(key), 0, 16);
            Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return new String(c.doFinal(unhex(h)), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException("DET dec", e);
        }
    }

    // Hash index
    public static String hashIndex(byte[] key, String value) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            d.update(key);
            d.update(value.getBytes(StandardCharsets.UTF_8));
            return hex(d.digest());
        } catch (Exception e) {
            throw new RuntimeException("hash", e);
        }
    }

    // HMAC-SHA256
    public static String hmacSHA256(byte[] key, String data) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return hex(m.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new RuntimeException("HMAC", e);
        }
    }

    public static boolean verifyHmac(byte[] key, String data, String tag) {
        return MessageDigest.isEqual(unhex(hmacSHA256(key, data)), unhex(tag));
    }

    //  ECDSA P-256
    public static KeyPair generateECDSAKeyPair() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new RuntimeException("ECDSA keygen", e);
        }
    }

    public static String ecdsaSign(PrivateKey priv, String data) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(priv);
            s.update(data.getBytes(StandardCharsets.UTF_8));
            return java.util.Base64.getEncoder().encodeToString(s.sign());
        } catch (Exception e) {
            throw new RuntimeException("ECDSA sign", e);
        }
    }

    public static boolean ecdsaVerify(PublicKey pub, String data, String b64) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(pub);
            s.update(data.getBytes(StandardCharsets.UTF_8));
            return s.verify(java.util.Base64.getDecoder().decode(b64));
        } catch (Exception e) {
            return false;
        }
    }

    // Boldyreva MOPE
    public static class BoldyrevaMOPE implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        private static final long GAP = 1_000_000L;
        private final java.util.TreeMap<Long, Long> ptToCt = new java.util.TreeMap<>();
        private final java.util.TreeMap<Long, Long> ctToPt = new java.util.TreeMap<>();

        public long encrypt(long v) {
            if (ptToCt.containsKey(v)) return ptToCt.get(v);
            long ct;
            if (ptToCt.isEmpty()) {
                ct = GAP;
            } else {
                Long lo = ptToCt.lowerKey(v), hi = ptToCt.higherKey(v);
                if (lo==null) ct = ptToCt.get(hi) / 2;
                else if (hi==null) ct = ptToCt.get(lo) + GAP;
                else {
                    long a = ptToCt.get(lo), b = ptToCt.get(hi);
                    ct = (a + b) / 2;
                    if (ct==a || ct==b) throw new RuntimeException("MOPE exhausted v=" + v);
                }
            }
            ptToCt.put(v, ct);
            ctToPt.put(ct, v);
            return ct;
        }

        public long decrypt(long ct) {
            Long v = ctToPt.get(ct);
            if (v==null) throw new IllegalArgumentException("Unknown MOPE ct: " + ct);
            return v;
        }
    }

    //  Paillier 2048-bit
    public static class PaillierPublicKey implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        public final BigInteger n, g, nSq;

        public PaillierPublicKey(BigInteger n, BigInteger g) {
            this.n = n;
            this.g = g;
            this.nSq = n.multiply(n);
        }
    }

    public static class PaillierPrivateKey implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        public final BigInteger lambda, mu;
        public final PaillierPublicKey pub;

        public PaillierPrivateKey(BigInteger l, BigInteger m, PaillierPublicKey p) {
            lambda = l;
            mu = m;
            pub = p;
        }
    }

    public static PaillierPrivateKey generatePaillierKeys(int bits) {
        SecureRandom rng = new SecureRandom();
        BigInteger p, q, n;
        do {
            p = BigInteger.probablePrime(bits / 2, rng);
            q = BigInteger.probablePrime(bits / 2, rng);
            n = p.multiply(q);
        }
        while (p.equals(q) || !n.gcd(p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE))).equals(BigInteger.ONE));
        BigInteger g = n.add(BigInteger.ONE), lambda = lcm(p.subtract(BigInteger.ONE), q.subtract(BigInteger.ONE)), mu = lambda.modInverse(n);
        return new PaillierPrivateKey(lambda, mu, new PaillierPublicKey(n, g));
    }

    public static BigInteger paillierEncrypt(long m, PaillierPublicKey pub) {
        return paillierEncrypt(BigInteger.valueOf(m), pub);
    }

    public static BigInteger paillierEncrypt(BigInteger m, PaillierPublicKey pub) {
        if (m.signum() < 0 || m.compareTo(pub.n) >= 0) throw new IllegalArgumentException("Paillier: out of range");
        SecureRandom rng = new SecureRandom();
        BigInteger r;
        do {
            r = new BigInteger(pub.n.bitLength(), rng);
        } while (r.compareTo(BigInteger.ONE) < 0 || r.compareTo(pub.n) >= 0 || !r.gcd(pub.n).equals(BigInteger.ONE));
        return pub.g.modPow(m, pub.nSq).multiply(r.modPow(pub.n, pub.nSq)).mod(pub.nSq);
    }

    public static BigInteger paillierDecrypt(BigInteger c, PaillierPrivateKey priv) {
        return c.modPow(priv.lambda, priv.pub.nSq).subtract(BigInteger.ONE).divide(priv.pub.n).multiply(priv.mu).mod(priv.pub.n);
    }

    public static BigInteger paillierAdd(BigInteger c1, BigInteger c2, PaillierPublicKey pub) {
        return c1.multiply(c2).mod(pub.nSq);
    }

    public static BigInteger paillierMulScalar(BigInteger c, long k, PaillierPublicKey pub) {
        return c.modPow(BigInteger.valueOf(k), pub.nSq);
    }

    // RSA 2048-bit unpadded
    public static KeyPair generateRSAKeyPair() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new RuntimeException("RSA keygen", e);
        }
    }

    public static BigInteger rsaEncrypt(long m, RSAPublicKey pub) {
        return BigInteger.valueOf(m).modPow(pub.getPublicExponent(), pub.getModulus());
    }

    public static BigInteger rsaDecrypt(BigInteger c, RSAPrivateCrtKey priv) {
        return c.modPow(priv.getPrivateExponent(), priv.getModulus());
    }

    public static BigInteger rsaMulCiphertexts(BigInteger c1, BigInteger c2, RSAPublicKey pub) {
        return c1.multiply(c2).mod(pub.getModulus());
    }

    //  ElGamal 2048-bit
    public static class ElGamalKeyPair implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        public final BigInteger p, g, x, y;

        public ElGamalKeyPair(BigInteger p, BigInteger g, BigInteger x, BigInteger y) {
            this.p = p;
            this.g = g;
            this.x = x;
            this.y = y;
        }
    }

    public static class ElGamalCiphertext implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        public final BigInteger a, b;

        public ElGamalCiphertext(BigInteger a, BigInteger b) {
            this.a = a;
            this.b = b;
        }
    }

    public static ElGamalKeyPair generateElGamalKeyPair() {
        BigInteger p = new BigInteger("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16);
        BigInteger g = BigInteger.TWO, x = new BigInteger(2048, new SecureRandom()).mod(p.subtract(BigInteger.TWO)).add(BigInteger.ONE);
        return new ElGamalKeyPair(p, g, x, g.modPow(x, p));
    }

    public static ElGamalCiphertext elgamalEncrypt(long m, ElGamalKeyPair kp) {
        return elgamalEncrypt(BigInteger.valueOf(m), kp);
    }

    public static ElGamalCiphertext elgamalEncrypt(BigInteger m, ElGamalKeyPair kp) {
        BigInteger k = new BigInteger(kp.p.bitLength() - 1, new SecureRandom());
        return new ElGamalCiphertext(kp.g.modPow(k, kp.p), m.multiply(kp.y.modPow(k, kp.p)).mod(kp.p));
    }

    public static BigInteger elgamalDecrypt(ElGamalCiphertext ct, ElGamalKeyPair kp) {
        return ct.b.multiply(ct.a.modPow(kp.x, kp.p).modInverse(kp.p)).mod(kp.p);
    }

    public static ElGamalCiphertext elgamalMul(ElGamalCiphertext c1, ElGamalCiphertext c2, ElGamalKeyPair kp) {
        return new ElGamalCiphertext(c1.a.multiply(c2.a).mod(kp.p), c1.b.multiply(c2.b).mod(kp.p));
    }

    // ORE Lewi
    private static final int ORE_BLOCKS = 8, ORE_BSZ = 256;

    public static class OREKey implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        public final byte[] k1, k2;

        public OREKey(byte[] k1, byte[] k2) {
            this.k1 = k1.clone();
            this.k2 = k2.clone();
        }
    }

    public static class ORECiphertext implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        public final byte[][] cL, cR;

        public ORECiphertext(byte[][] cL, byte[][] cR) {
            this.cL = cL;
            this.cR = cR;
        }
    }

    public static OREKey generateOREKey() {
        byte[] k1 = new byte[32], k2 = new byte[32];
        SecureRandom r = new SecureRandom();
        r.nextBytes(k1);
        r.nextBytes(k2);
        return new OREKey(k1, k2);
    }

    public static ORECiphertext oreEncrypt(long pt, OREKey key) {
        byte[] bl = oreSplit(pt);
        byte[][] cL = new byte[ORE_BLOCKS][], cR = new byte[ORE_BLOCKS][];
        for (int i = 0; i < ORE_BLOCKS; i++) {
            cL[i] = aesPRP(key.k1, oreLeft(bl, i));
            cR[i] = hmacB(key.k2, oreRight(cL[i], bl[i], i));
        }
        return new ORECiphertext(cL, cR);
    }

    public static int oreCompare(ORECiphertext a, ORECiphertext b, OREKey key) {
        for (int i = 0; i < ORE_BLOCKS; i++) {
            int av = oreRec(a, i, key), bv = oreRec(b, i, key);
            if (av!=bv) return Integer.compare(av, bv);
        }
        return 0;
    }

    public static long oreDecrypt(ORECiphertext ct, OREKey key) {
        long v = 0;
        for (int i = 0; i < ORE_BLOCKS; i++) v = (v << 8) | (oreRec(ct, i, key) & 0xFF);
        return v;
    }

    private static int oreRec(ORECiphertext ct, int i, OREKey key) {
        for (int v = 0; v < ORE_BSZ; v++)
            if (Arrays.equals(hmacB(key.k2, oreRight(ct.cL[i], (byte) v, i)), ct.cR[i])) return v;
        throw new IllegalStateException("ORE fail block " + i);
    }

    private static byte[] oreSplit(long v) {
        byte[] b = new byte[ORE_BLOCKS];
        for (int i = ORE_BLOCKS - 1; i >= 0; i--) {
            b[i] = (byte) (v & 0xFF);
            v >>>= 8;
        }
        return b;
    }

    private static byte[] oreLeft(byte[] bl, int idx) {
        ByteBuffer buf = ByteBuffer.allocate(16);
        for (int j = 0; j < ORE_BLOCKS; j++) buf.put(j <= idx ? bl[j]:0);
        buf.putInt(idx);
        buf.putInt(0);
        return buf.array();
    }

    private static byte[] oreRight(byte[] cLi, byte bv, int idx) {
        ByteBuffer buf = ByteBuffer.allocate(21);
        buf.put(cLi);
        buf.put(bv);
        buf.putInt(idx);
        return buf.array();
    }

    // Shared helpers
    private static byte[] aesPRP(byte[] key, byte[] block) {
        try {
            Cipher a = Cipher.getInstance("AES/ECB/NoPadding");
            a.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
            return a.doFinal(block);
        } catch (Exception e) {
            throw new RuntimeException("AES-PRP", e);
        }
    }

    private static byte[] hmacB(byte[] key, byte[] msg) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(msg);
        } catch (Exception e) {
            throw new RuntimeException("HMAC", e);
        }
    }

    private static byte[] sha256(byte[] d) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(d);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static BigInteger lcm(BigInteger a, BigInteger b) {
        return a.multiply(b).abs().divide(a.gcd(b));
    }

    public static byte[] generateKey256() {
        byte[] k = new byte[32];
        new SecureRandom().nextBytes(k);
        return k;
    }

    public static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    public static byte[] unhex(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2)
            out[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4) + Character.digit(hex.charAt(i + 1), 16));
        return out;
    }
}
