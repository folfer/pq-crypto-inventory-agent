package com.acme;

import java.security.*;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

public final class Crypto {

    public KeyPair rsaKeys() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    public KeyPair ecKeys() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("EC").generateKeyPair();
    }

    public KeyAgreement agreement() throws GeneralSecurityException {
        return KeyAgreement.getInstance("ECDH");
    }

    public Signature legacySigner() throws GeneralSecurityException {
        return Signature.getInstance("SHA1withRSA");
    }

    public Signature deviceSigner() throws GeneralSecurityException {
        return Signature.getInstance("SHA256withECDSA");
    }

    public Cipher keyTransport() throws GeneralSecurityException {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    }

    public Cipher legacyCipher() throws GeneralSecurityException {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }

    public MessageDigest checksum() throws GeneralSecurityException {
        return MessageDigest.getInstance("MD5");
    }

    public MessageDigest digest() throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256");
    }

    public KeyPair dhKeys() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("DH").generateKeyPair();
    }

    public KeyPair fromConfig(Config cfg) throws GeneralSecurityException {
        return KeyPairGenerator.getInstance(cfg.keyAlgorithm()).generateKeyPair();
    }
}
