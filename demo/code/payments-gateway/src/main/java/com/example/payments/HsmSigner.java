package com.example.payments;

import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;

/** Signs settlement files with a key that never leaves the HSM. */
public class HsmSigner {

    private final Provider provider;
    private final KeyStore keyStore;

    public HsmSigner(char[] pin) throws Exception {
        provider = Security.getProvider("SunPKCS11").configure("config/hsm/pkcs11.cfg");
        Security.addProvider(provider);
        keyStore = KeyStore.getInstance("PKCS11", provider);
        keyStore.load(null, pin);
    }

    public byte[] sign(byte[] data) throws Exception {
        PrivateKey key = (PrivateKey) keyStore.getKey("settlement-signing", null);
        Signature signature = Signature.getInstance("SHA256withRSA", provider);
        signature.initSign(key);
        signature.update(data);
        return signature.sign();
    }
}
