package crypto;

import java.io.*;
import java.math.BigInteger;
import java.security.*;
import java.security.interfaces.*;
import java.security.spec.*;

public class ClientKeyStore implements Serializable {
    private static final long serialVersionUID = 2L;

    public byte[] rndKey, detKey, hashKey, hmacKey;

    public transient PrivateKey ecdsaPrivKey;
    public transient PublicKey ecdsaPubKey;
    private byte[] ecdsaPrivEnc, ecdsaPubEnc;

    public CryptoLib.BoldyrevaMOPE mopeAge, mopeSalary;

    public transient CryptoLib.PaillierPrivateKey paillierPrivKey;
    private BigInteger paillierN, paillierG, paillierLambda, paillierMu;

    public transient KeyPair rsaKeyPair;
    private byte[] rsaPrivEnc, rsaPubEnc;

    public CryptoLib.ElGamalKeyPair elgamalKeyPair;
    public CryptoLib.OREKey oreKey;

    public static ClientKeyStore generate() {
        System.out.println("[KeyStore] Generating cryptographic keys...");
        ClientKeyStore ks = new ClientKeyStore();
        ks.rndKey = CryptoLib.generateKey256();
        ks.detKey = CryptoLib.generateKey256();
        ks.hashKey = CryptoLib.generateKey256();
        ks.hmacKey = CryptoLib.generateKey256();
        System.out.println("AES/GCM, AES/CTR, Hash, HMAC (4 x 256-bit)");
        KeyPair ec = CryptoLib.generateECDSAKeyPair();
        ks.ecdsaPrivKey = ec.getPrivate();
        ks.ecdsaPubKey = ec.getPublic();
        System.out.println("ECDSA P-256");
        ks.mopeAge = new CryptoLib.BoldyrevaMOPE();
        ks.mopeSalary = new CryptoLib.BoldyrevaMOPE();
        System.out.println("Boldyreva MOPE (age + salary)");
        System.out.print("Paillier 2048-bit ... ");

        ks.paillierPrivKey = CryptoLib.generatePaillierKeys(2048);

        System.out.print("RSA 2048-bit      ... ");

        ks.rsaKeyPair = CryptoLib.generateRSAKeyPair();

        System.out.print("ElGamal 2048-bit  ... ");

        ks.elgamalKeyPair = CryptoLib.generateElGamalKeyPair();

        ks.oreKey = CryptoLib.generateOREKey();
        System.out.println("ORE Lewi-Wu");
        return ks;
    }

    public void save(String path) throws Exception {
        ecdsaPrivEnc = ecdsaPrivKey.getEncoded();
        ecdsaPubEnc = ecdsaPubKey.getEncoded();
        rsaPrivEnc = rsaKeyPair.getPrivate().getEncoded();
        rsaPubEnc = rsaKeyPair.getPublic().getEncoded();
        paillierN = paillierPrivKey.pub.n;
        paillierG = paillierPrivKey.pub.g;
        paillierLambda = paillierPrivKey.lambda;
        paillierMu = paillierPrivKey.mu;
        try (ObjectOutputStream o = new ObjectOutputStream(new FileOutputStream(path))) {
            o.writeObject(this);
        }
    }

    public static ClientKeyStore load(String path) throws Exception {
        ClientKeyStore ks;
        try (ObjectInputStream i = new ObjectInputStream(new FileInputStream(path))) {
            ks = (ClientKeyStore) i.readObject();
        }
        KeyFactory ecKF = KeyFactory.getInstance("EC");
        ks.ecdsaPrivKey = ecKF.generatePrivate(new PKCS8EncodedKeySpec(ks.ecdsaPrivEnc));
        ks.ecdsaPubKey = ecKF.generatePublic(new X509EncodedKeySpec(ks.ecdsaPubEnc));
        KeyFactory rsaKF = KeyFactory.getInstance("RSA");
        ks.rsaKeyPair = new KeyPair(
                rsaKF.generatePublic(new X509EncodedKeySpec(ks.rsaPubEnc)),
                rsaKF.generatePrivate(new PKCS8EncodedKeySpec(ks.rsaPrivEnc)));
        ks.paillierPrivKey = new CryptoLib.PaillierPrivateKey(
                ks.paillierLambda, ks.paillierMu,
                new CryptoLib.PaillierPublicKey(ks.paillierN, ks.paillierG));
        return ks;
    }

    public RSAPublicKey rsaPub() {
        return (RSAPublicKey) rsaKeyPair.getPublic();
    }

    public RSAPrivateCrtKey rsaPriv() {
        return (RSAPrivateCrtKey) rsaKeyPair.getPrivate();
    }
}
