package org.gluu.agama.openbanking.consent;

import io.jans.as.model.config.WebKeysConfiguration;
import io.jans.as.model.crypto.AbstractCryptoProvider;
import io.jans.as.model.crypto.signature.SignatureAlgorithm;
import io.jans.as.model.exception.CryptoProviderException;
import io.jans.as.model.exception.InvalidJwtException;
import io.jans.as.model.jwk.JSONWebKey;
import io.jans.as.model.jwk.Use;
import io.jans.as.model.jwt.Jwt;
import io.jans.as.server.model.config.ConfigurationFactory;
import io.jans.service.cdi.util.CdiUtil;
import io.jans.util.security.CertificateHelper;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import org.json.JSONObject;
import org.json.JSONTokener;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

// import static org.gluu.agama.openbanking.consent.SigningKeyResolutionMethod.*;

public class CryptoHelper {
    
    // public enum JwtVerificationResult {
    //     JWT_VERIFICATION_SUCCESS,
    //     JWT_VERIFICATION_FAILURE,
    // }

    private static final int MAX_OBIE_CHAIN_DEPTH = 5;

    private static final String OBIE_CERTIFICATES_PATH_PROPERTY = "obie.certificates.path";

    private static final String DEFAULT_OBIE_CERTIFICATES_PATH = "/opt/jans/jetty/jans-auth/custom/obie_roots.pem";

    private static final String TEST_OBIE_SIGNED_KEY_ID = "signing_obie";

    private static volatile Supplier<List<X509Certificate>> obieCertificatesSupplier;

    private static final Logger log = LoggerFactory.getLogger(CryptoHelper.class);

    private static AbstractCryptoProvider obtainCryptoProvider() {

        return CdiUtil.bean(AbstractCryptoProvider.class);
    }

    public static class FileBasedJwks implements Supplier<JSONObject> {

        private final String filepath;

        public FileBasedJwks(String filepath) {

            this.filepath = filepath;
        }

        @Override
        public JSONObject get() {

            try (FileReader reader = new FileReader(filepath)) {
                JSONTokener tokener  = new JSONTokener(reader);
                return new JSONObject(tokener);
            }catch(IOException e) {
                throw new RuntimeException("Failed to load jwks",e);
            }
        }
    }

    public static class BlankSecretSupplier implements  Supplier<String> {

        @Override
        public String get() {

            return "";
        }
    }

    public static class FileBasedObieCertificates implements Supplier<List<X509Certificate>> {

        private final String filepath;
        private volatile List<X509Certificate> certificates;

        public FileBasedObieCertificates(String filepath) {

            this.filepath = filepath;
        }

        @Override
        public List<X509Certificate> get() {

            List<X509Certificate> result = certificates;
            if (result == null) {
                result = parseCertificateBundle(filepath);
                certificates = result;
            }
            return result;
        }

        private static List<X509Certificate> parseCertificateBundle(String filepath) {

            try (BufferedReader reader = new BufferedReader(new FileReader(filepath))) {

                StringBuilder pemBlock = new StringBuilder();
                List<X509Certificate> certs = new ArrayList<>();
                String line;
                while ((line = reader.readLine()) != null) {

                    if (line.contains("-----END CERTIFICATE-----")) {
                        certs.add(CertificateHelper.loadCertificate(pemBlock.toString()));
                        pemBlock.setLength(0);
                    } else if (!line.contains("-----BEGIN CERTIFICATE-----")) {
                        pemBlock.append(line);
                    }
                }

                if (certs.isEmpty())
                    throw new RuntimeException("No certificates found in obie certificate bundle: " + filepath);

                return certs;
            } catch (IOException | CertificateException e) {
                throw new RuntimeException("Failed to load obie certificate bundle: " + filepath, e);
            }
        }
    }

    public static JwtVerificationResult verifyJwt(String encodedJwt, 
        Supplier<JSONObject> jwksSupplier, Supplier<String> secretSupplier) throws InvalidJwtException, CryptoProviderException {
        
        if (encodedJwt == null) 
            throw new IllegalArgumentException("encodedJwt is required");

        Jwt jwt = Jwt.parse(encodedJwt);
        
        JSONObject jwks = jwksSupplier.get();
        
        AbstractCryptoProvider cryptoProvider = obtainCryptoProvider();

        final boolean verified = cryptoProvider.verifySignature(
                jwt.getSigningInput(),jwt.getEncodedSignature(),
                jwt.getHeader().getKeyId(), jwks,
                secretSupplier.get(),jwt.getHeader().getSignatureAlgorithm()
        );

        return verified == true ? JwtVerificationResult.JWT_VERIFICATION_SUCCESS : JwtVerificationResult.JWT_VERIFICATION_FAILED;
    }

    public static String signJwt(JSONObject payload, JwtSigningOptions signOpts) throws InvalidJwtException, CryptoProviderException {

        if (payload == null) 
            throw new IllegalArgumentException("Payload is required");

        if (signOpts == null) 
            throw new IllegalArgumentException("Jwt signing options are required");

        final String keyId = resolveJwtSigningKey(signOpts);

        JSONObject header = createJwtHeaderForPayloadSigning(keyId,signOpts.getSignatureAlgorithm());

        String encodedHeader = Base64.getEncoder().withoutPadding()
            .encodeToString(header.toString().getBytes(StandardCharsets.UTF_8));
        
        String encodedPayload = Base64.getEncoder().withoutPadding()
            .encodeToString(payload.toString().getBytes(StandardCharsets.UTF_8));
        
        String signingInput = encodedHeader + "." + encodedPayload;
        AbstractCryptoProvider cryptoProvider = obtainCryptoProvider();
        String signature = cryptoProvider.sign(signingInput,keyId,null,signOpts.getSignatureAlgorithm());

        return signingInput + "." + signature;
    }

    /* 
    public static boolean testVerifyJwt() throws Exception {

        final String signedJwt = "eyJhbGciOiJSUzUxMiIsImtpZCI6InNpZ25pbmdfnullNDZjZGIyM2UtOGI2My00Njg1LWFkZDctNWJmMzAwZWEwNzgwIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ0ZXN0LXVzZXIiLCJpc3MiOiJodHRwczovL3Rlc3QuZXhhbXBsZS5jb20iLCJhdWQiOiJteS1hcGkiLCJjdXN0b20iOiJoZWxsby13b3JsZCIsImlhdCI6MTc5MzEwNzg1NCwiZXhwIjoxNzkzMTExNDU0fQ.J5RqE0liuplYMlN6s2wlLkrtQTJlkM8kVC9N5B6SU-hOMhNBoKFMeQuI5gOQQXqn7tOkT8bQCYpfQl0sk9wAncJMnMVCO0_sCPbV1dsnZt2G77hN9jI2IWtemZ-zKvq3g8LAF1mlRKUNovkns6Iq-WHgWuM27DK_dWXUzPHxhFstf8ArKunN5FHQ9nGB273yxQBK0zUS3N1gwhg2Y_I82qFt5xn9UW8k23UONUDdFzeUC7EdTGRhvAQr9Rj802z7wm74QB1tri2MjXPgmhYebpmAxYfUMdlSyCGQcOuCzQsW2mM-yiRQHA1diO8JlTA_GsKYTpltNSXnMRKNFtqPakgb6N1zPL-l5rOKn-U-hG2lkMIA8SbpjChGrMs5aoejJ866SGd09SpUmAx0Ilk9t8JlDiHRs5StNjwidaIujZ85EiHPuwF2UNAHiSYcCEEds63DWKTw6Fy9pKqunITtJc3lgpI3PLwPJ2cIntaml7GCExUJF-kkDn-4eN9vlcoyLcI5_VT5nzUnnwUB_Y2dNUUHs6pzKjIqCDYnQyHR4_jH1BHStQdBBQ6Uk2Th-jjvw7-bHF5AFeRNCX6Sdk9ajWuilFofBg8QGnfAyrfT5J51EDkQdvfc42LXpnXLNDG2NRlhEPhSHAY3NqVFHTuLoj6KRRT9CSBGRuQQorErv3I";
        final String jwksPath = "/opt/jans/jetty/jans-auth/custom/test_jwks.json";

        JwtVerificationResult res = verifyJwt(signedJwt, new FileBasedJwks(jwksPath), new BlankSecretSupplier());
        return res == JwtVerificationResult.JWT_VERIFICATION_SUCCESS ? true : false;
    }*/

    /*
    public static String testSignJwt() throws Exception {

        if (System.getProperty(OBIE_CERTIFICATES_PATH_PROPERTY) == null) {
            System.setProperty(OBIE_CERTIFICATES_PATH_PROPERTY, DEFAULT_OBIE_CERTIFICATES_PATH);
        }

        JSONObject jwt = createJwt();
        JwtSigningOptions signOpts = JwtSigningOptions.of(null,SignatureAlgorithm.RS512,SigningKeyResolutionMethod.RESOLVE_BY_SIGNATURE_ALGORITHM);
        String signedJwt = signJwt(jwt,signOpts);

        String keyId = Jwt.parse(signedJwt).getHeader().getKeyId();
        if (TEST_OBIE_SIGNED_KEY_ID.equals(keyId))
            throw new RuntimeException("OBIE-signed signing key was selected for jwt signing: " + keyId);

        log.info("Test signing jwt test.\n" +
            "Selected signing key id: " + keyId + "\n" +
            "Signed JWT: " + signedJwt + "\n"
        );
        return signedJwt;
    }*/

    private static JSONObject createJwtHeaderForPayloadSigning(String keyId,SignatureAlgorithm signAlgorithm) {

        JSONObject ret = new JSONObject();
        ret.put("typ","JWT");
        ret.put("kid",keyId);
        ret.put("alg",signAlgorithm.getName());
        return ret;
    }

    private static JSONObject createJwt() {

        JSONObject jwt = new JSONObject();
        jwt.put("sub", "test-user");
        jwt.put("iss", "https://gluu-test-server.local");
        jwt.put("aud", "https://openbanking-server.com");
        jwt.put("iat",System.currentTimeMillis());
        jwt.put("exp",System.currentTimeMillis()+3600);
        jwt.put("custom", "hello");
        return jwt; 
    }

    /* 
    private static String resolveJwtSigningKey(JwtSigningOptions signingOpts) {

        switch(signingOpts.getSigningKeyResolutionMethod()) {
            case RESOLVE_BY_KEY_ID:
                return resolveJwtSigningKeyByKeyId(signingOpts.getKeyId());
            case RESOLVE_BY_SIGNATURE_ALGORITHM:
                return resolveJwtSigningKeyBySignatureAlgorithm(signingOpts.getSignatureAlgorithm());
        }

        return null;
    }*/

    private static String resolveJwtSigningKey(JwtSigningOptions signingOpts) {

        switch(signingOpts.getSigningKeyResolutionMethod()) {

            case SigningKeyResolutionMethod.RESOLVE_BY_KEY_ID:
                return resolveJwtSigningKeyByKeyId(signingOpts.getKeyId());

            case SigningKeyResolutionMethod.RESOLVE_BY_SIGNATURE_ALGORITHM:
                return resolveJwtSigningKeyBySignatureAlgorithm(
                    signingOpts.getSignatureAlgorithm()
                );
        }

        throw new RuntimeException(
            "Unsupported JWT signing key resolution method: "
            + signingOpts.getSigningKeyResolutionMethod()
        );
    }    


    private static String resolveJwtSigningKeyByKeyId(String keyId) {

        if (keyId == null)
            throw new RuntimeException("keyId is required when resolving jwt signing key by keyId");

        return keyId;
    }

    private static String resolveJwtSigningKeyBySignatureAlgorithm(SignatureAlgorithm signAlg) {

        List<JSONWebKey> signingKeysByAlg = resolveSigningKeysByAlgorithm(signAlg);
        return chooseAppropriateJwtSigningKey(signingKeysByAlg,signAlg);
    }

    private static List<JSONWebKey> resolveSigningKeysByAlgorithm(SignatureAlgorithm signAlg) {

        ConfigurationFactory configFactory = CdiUtil.bean(ConfigurationFactory.class);
        WebKeysConfiguration webKeysConfig = configFactory.getWebKeysConfiguration();
        return webKeysConfig.getKeys(signAlg.getAlg()).stream()
            .filter(config -> config.getUse() == Use.SIGNATURE)
            .toList();
    }

    private static boolean isSignedByObie(JSONWebKey key, Map<String, X509Certificate> certIndex,
        Set<String> obieAnchorSubjects) {

        List<String> x5c = key.getX5c();
        if (x5c == null || x5c.isEmpty())
            return false;

        X509Certificate current = decodeCertificate(x5c.get(0));
        Set<String> visited = new HashSet<>();
        visited.add(current.getSubjectDN().getName());

        for (int depth = 0; depth < MAX_OBIE_CHAIN_DEPTH; depth++) {

            String issuer = current.getIssuerDN().getName();
            if (obieAnchorSubjects.contains(issuer)) {
                X509Certificate anchor = certIndex.get(issuer);
                return anchor != null && verifiesWith(current, anchor);
            }

            X509Certificate next = certIndex.get(issuer);
            if (next == null || !visited.add(next.getSubjectDN().getName()))
                return false;

            if (!verifiesWith(current, next))
                return false;

            current = next;
        }

        return false;
    }

    private static Map<String, X509Certificate> buildCertificateIndex(List<JSONWebKey> signingKeys,
        List<X509Certificate> obieAnchors) {

        Map<String, X509Certificate> index = new HashMap<>();

        for (JSONWebKey key : signingKeys) {
            for (X509Certificate cert : decodeX5cChain(key)) {
                index.putIfAbsent(cert.getSubjectDN().getName(), cert);
            }
        }

        for (X509Certificate anchor : obieAnchors) {
            index.putIfAbsent(anchor.getSubjectDN().getName(), anchor);
        }

        return index;
    }

    private static Set<String> toObieAnchorSubjects(List<X509Certificate> obieAnchors) {

        return obieAnchors.stream()
            .map(cert -> cert.getSubjectDN().getName())
            .collect(Collectors.toSet());
    }

    private static List<X509Certificate> decodeX5cChain(JSONWebKey key) {

        List<String> x5c = key.getX5c();
        if (x5c == null)
            return List.of();

        List<X509Certificate> certs = new ArrayList<>(x5c.size());
        for (String entry : x5c) {
            certs.add(decodeCertificate(entry));
        }
        return certs;
    }

    private static X509Certificate decodeCertificate(String base64EncodedCertificate) {

        try {
            return CertificateHelper.loadCertificate(base64EncodedCertificate);
        } catch (CertificateException e) {
            throw new RuntimeException("Failed to decode certificate from x5c entry", e);
        }
    }

    private static boolean verifiesWith(X509Certificate child, X509Certificate parent) {

        try {
            child.verify(parent.getPublicKey());
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static List<X509Certificate> obtainObieCertificates() {

        String path = System.getProperty(OBIE_CERTIFICATES_PATH_PROPERTY);
        if (path == null)
            return List.of();

        Supplier<List<X509Certificate>> supplier = obieCertificatesSupplier;
        if (supplier == null) {
            supplier = new FileBasedObieCertificates(path);
            obieCertificatesSupplier = supplier;
        }
        return supplier.get();
    }

    private static String chooseAppropriateJwtSigningKey(List<JSONWebKey> signingKeys,SignatureAlgorithm signAlg) {

        if (signingKeys == null || signingKeys.isEmpty())
            throw new RuntimeException("No signing key found for algorithm " + signAlg.getName());

        List<X509Certificate> obieCertificates = obtainObieCertificates();
        Map<String, X509Certificate> certIndex = buildCertificateIndex(signingKeys, obieCertificates);
        Set<String> obieAnchorSubjects = toObieAnchorSubjects(obieCertificates);

        for (JSONWebKey key : signingKeys) {
            log.info("Checking key " + key.getKid() + " is OBIE signed");
            if (!isSignedByObie(key, certIndex, obieAnchorSubjects))
                return key.getKid();
            
            log.info("Key is signed by OBIE");
        }

        throw new RuntimeException("All available signing keys are signed by OBIE for algorithm " + signAlg.getName());
    }

}
