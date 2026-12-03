package org.gluu.agama.openbanking.consent;

import org.json.JSONObject;

import io.jans.as.model.crypto.signature.SignatureAlgorithm;

public class JwtSigningOptions {

    private final String keyId;
    private final SignatureAlgorithm signatureAlgorithm;
    private final SigningKeyResolutionMethod signingKeyResolutionMethod;

    private JwtSigningOptions(String keyId, SignatureAlgorithm signatureAlgorithm,
            SigningKeyResolutionMethod signingKeyResolutionMethod) {

        this.keyId = keyId;
        this.signatureAlgorithm = signatureAlgorithm;
        this.signingKeyResolutionMethod = signingKeyResolutionMethod;
    }

    public String getKeyId() {

        return keyId;
    }

    public SignatureAlgorithm getSignatureAlgorithm() {

        return signatureAlgorithm;
    }

    public SigningKeyResolutionMethod getSigningKeyResolutionMethod() {

        return signingKeyResolutionMethod;
    }

    public static JwtSigningOptions of(String keyId, SignatureAlgorithm signatureAlgorithm,
        SigningKeyResolutionMethod signingKeyResolutionMethod ) {


        if (signatureAlgorithm == null) 
            throw new IllegalArgumentException("Signature algorithm is required");
        
        if (signingKeyResolutionMethod == null)
            throw new IllegalArgumentException("Signing key resolution method is required");


        return new JwtSigningOptions(keyId, signatureAlgorithm,signingKeyResolutionMethod);
    }


}
