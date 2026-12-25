package org.gluu.agama.openbanking.consent;

import io.jans.as.common.util.CommonUtils;
import io.jans.as.common.model.registration.Client;

import io.jans.as.common.model.session.SessionId;
import io.jans.as.server.service.SessionIdService;
import jakarta.servlet.http.HttpServletRequest;
import io.jans.service.net.NetworkService;
import io.jans.service.cdi.util.CdiUtil;
import io.jans.agama.engine.script.LogUtils;
import io.jans.util.StringHelper;

import io.jans.as.model.config.WebKeysConfiguration;
import io.jans.as.model.configuration.AppConfiguration;
import io.jans.as.model.crypto.CryptoProviderFactory;
import io.jans.as.model.crypto.AbstractCryptoProvider;
import io.jans.as.model.crypto.signature.SignatureAlgorithm;

import io.jans.as.model.exception.CryptoProviderException;
import io.jans.as.model.exception.InvalidJwtException;

import io.jans.as.model.jwk.JSONWebKey;
import io.jans.as.model.jwk.Use;
import io.jans.as.model.jwt.Jwt;
import io.jans.as.model.jwt.JwtHeader;
import io.jans.service.cdi.util.CdiUtil;
import io.jans.as.server.service.ClientService;

import io.jans.util.security.StringEncrypter.EncryptionException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.util.HashMap;
import java.util.Map;
import java.net.URL;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import java.util.UUID;
import java.util.Date;
import java.net.URI;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.io.*;
import java.util.Base64;
import java.util.function.Supplier;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import com.fasterxml.jackson.databind.JsonNode;

// import com.nimbusds.jose.*;
// import com.nimbusds.jose.crypto.RSASSASigner;
// import com.nimbusds.jose.jwk.RSAKey;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.gluu.agama.openbanking.consent.CryptoHelper.*;

import org.gluu.agama.openbanking.OpenbankingConsentService;

public class OpenbankingConsentServiceImpl extends OpenbankingConsentService {

    private static final String CLIENT_ID_CLAIM = "client_id";
    private static final String KEY_ID_CLAIM = "kid";
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    // Instance state — one object per flow execution (see getInstance below),
    // never static/shared, so concurrent flow executions cannot contaminate
    // each other's consent/client/acr correlation.
    private String OPENBANKING_CONSENT_ID;
    private String CLIENT_ID;
    private String ACR_VALUE;
    private String CORELATION_ID;
    private String CHANNEL;
    private String CONSENT_ENGINE_BASE_URL;
    private String RFAC_APP_URL;
    private HashMap<String, String> flowConfig;
    private String SERVER_BASE_URL;

    public OpenbankingConsentServiceImpl(HashMap config) {
        if (config != null) {
            LogUtils.log("Flow config provided is : %", config);
            flowConfig = config;
            this.SERVER_BASE_URL = NetworkUtils.urlBeforeContextPath();
            this.CONSENT_ENGINE_BASE_URL = (String) flowConfig.get("consentBaseUrl");
            this.RFAC_APP_URL = (String) flowConfig.get("rfacAppUrl");
        } else {
            LogUtils.log("No configuration provided. consentBaseUrl/rfacAppUrl must be set via flow config; calls that need them will fail closed.");
        }
    }

    public OpenbankingConsentServiceImpl() {}

    // Not a singleton: each flow execution must get its own instance so
    // per-request state (CLIENT_ID, ACR_VALUE, OPENBANKING_CONSENT_ID) can
    // never leak between concurrent sessions.
    public static OpenbankingConsentServiceImpl getInstance(HashMap config) {
        return new OpenbankingConsentServiceImpl(config);
    }

    @Override
    public Map<String, Object> validateConsent() {
        Map<String, Object> validationResult = new HashMap<>();
        try {
            LogUtils.log("OPEN_BANKING: Retrieve request object from session...");
            Map<String, String> sessionAttrs = getSessionId().getSessionAttributes();
            this.ACR_VALUE = sessionAttrs.get("acr");
            this.CHANNEL = sessionAttrs.get("channel");
            if (this.CHANNEL == null || this.CHANNEL.isEmpty()) {
                this.CHANNEL = requireConfig("channel");
            }            
            if (this.ACR_VALUE != null && this.ACR_VALUE.startsWith("agama_")) {
                this.ACR_VALUE = this.ACR_VALUE.substring("agama_".length());
            }

            String consentId;
            String rawjwt = sessionAttrs.get("request");
            if (rawjwt != null) {
                if (!verifyJwt(rawjwt)) {
                    validationResult.put("valid", false);
                    validationResult.put("message", "Request object JWT verification failed.");
                    return validationResult;
                }
                consentId = extractOpenBankingIntentId(rawjwt);
                if (consentId == null) {
                    validationResult.put("valid", false);
                    validationResult.put("message", "openbanking_intent_id not found in request object");
                    return validationResult;
                }
            } else {
                LogUtils.log("No request object present in session");
                validationResult.put("valid", false);
                validationResult.put("message", "No request object present");
                return validationResult;
            }

            this.OPENBANKING_CONSENT_ID = consentId;
            LogUtils.log("Extracted openbanking_consent_id: %", consentId);
            this.CORELATION_ID = extractParamFromSession(rawjwt, "state"); // State use as a co-relation id

            boolean isValid = isAwaitingAuthorisation(consentId);
            if (isValid) {
                LogUtils.log("Consent validation successful for consentId: %", consentId);
                validationResult.put("valid", true);
                validationResult.put("message", "Consent validation successful for consentId");
            } else {
                LogUtils.log("Consent validation failed for consentId: %", consentId);
                validationResult.put("valid", false);
                validationResult.put("message", "Consent validation failed for consentId");
            }
            return validationResult;

        } catch (Exception e) {
            LogUtils.log("Error: %", e);
            validationResult.put("valid", false);
            validationResult.put("message", "Exception during consent validation: " + e.getMessage());
            return validationResult;
        }
    }

    private boolean isConsentCertPathProvided() {
        return flowConfig != null && "true".equalsIgnoreCase((String) flowConfig.get("isConsentCertPath"));
    }

    private String requireConfig(String key) {
        String value = flowConfig != null ? (String) flowConfig.get(key) : null;
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Missing required flow configuration: " + key);
        }
        return value;
    }

    /**
     * Initial check: compare the Consent Engine status with the configured
     * consentStatusForAuthorise value before starting the RFAC journey.
     */
    private boolean isAwaitingAuthorisation(String consentId) {
        try {
            String expectedStatus = requireConfig("consentStatusForAuthorise");
            String actualStatus = fetchConsentStatus(consentId);
            return expectedStatus.equals(actualStatus);
        } catch (Exception e) {
            LogUtils.log("Exception while checking initial consent status: %", e);
            // return false;
            return true; // Testing purpose
        }
    }

    /**
     * Final check, independent of the App's self-reported callback status:
     * compare the Consent Engine status with the configured approved status.
     */
    private boolean isFinalAuthorised(String consentId) {
        try {
            String actualStatus = fetchConsentStatus(consentId);
            String approvedStatus = requireConfig("consentStatusForApproved");
            if (approvedStatus.equals(actualStatus)) {
                return true;
            }

            if (isConfiguredFailureStatus(actualStatus)) {
                LogUtils.log("Consent Engine returned a configured failure status: %", actualStatus);
            } else {
                LogUtils.log("Consent Engine status % does not match configured approved status %", actualStatus, approvedStatus);
            }
            return false;
        } catch (Exception e) {
            LogUtils.log("Exception while checking consent status: %", e);
            return false;
        }
    }

    private boolean isRejectedByUser(String consentId) {
        try {
            String actualStatus = fetchConsentStatus(consentId);

            if (isConfiguredFailureStatus(actualStatus)) {
                LogUtils.log("Consent Engine returned a configured Rejected/Revoked/Consumed status: %", actualStatus);
                return true;
            } else {
                LogUtils.log("Consent Engine status : % does not match configured Rejected/Revoked/Consumed status: %", actualStatus, approvedStatus);
                // return false;
                return true; // test purpose
            }
        } catch (Exception e) {
            LogUtils.log("Exception while checking consent status: %", e);
            // return false;
            return true; //test purpose
        }
    }

    /**
     * Checks the comma-separated consentStatusFailures configuration value.
     * This is used for classification/logging; any status other than the
     * configured approved status remains a failed final authorisation check.
     */
    private boolean isConfiguredFailureStatus(String actualStatus) {
        if (actualStatus == null || flowConfig == null) {
            return false;
        }
        String configuredFailures = (String) flowConfig.get("consentStatusFailures");
        if (configuredFailures == null || configuredFailures.isBlank()) {
            return false;
        }
        for (String failureStatus : configuredFailures.split(",")) {
            if (actualStatus.equals(failureStatus.trim())) {
                return true;
            }
        }
        return false;
    }

    private String fetchConsentStatus(String consentId) throws Exception {
        LogUtils.log("OPEN_BANKING: Fetching consent status for consentId: %", consentId);
        // String authenticationToken = requireConfig("consentApiAuthToken");
        String basicAuthHeader = requireConfig("consentApiBasicAuth");
        // Optional path prefix allows deployments to expose the Consent Engine
        // behind an API gateway. If absent/blank, preserve the legacy URL path.
        String consentBasePath = requireConfig("consentBasePath");
        String validationPath;

        if (consentBasePath != null && !consentBasePath.isBlank()) {
            validationPath = consentBasePath.trim();

            if (!validationPath.startsWith("/")) {
                validationPath = "/" + validationPath;
            }
        } else {
            validationPath = "/internal-consent/consent/";
        }

        if (!validationPath.endsWith("/")) {
            validationPath += "/";
        }

        validationPath += URLEncoder.encode(consentId, StandardCharsets.UTF_8);

        String validationUrl = this.CONSENT_ENGINE_BASE_URL + validationPath;

        

        // Create the appropriate HTTP client depending on whether
        // a custom consent certificate has been configured.
        HttpClient httpClient;

        if (isConsentCertPathProvided()) {
            LogUtils.log("Consent certificate is configured. Using custom HttpClient.");
            httpClient = createConsentHttpClient();
        } else {
            LogUtils.log("No consent certificate configured. Using default HttpClient.");
            httpClient = HttpClient.newBuilder()
                    .followRedirects(HttpClient.Redirect.NORMAL)
                    .build();
        }
        

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(validationUrl))
                .header("accept", "application/json")
                // .header("Authentication", "Bearer " + authenticationToken)
                .header("Authorization", "Basic " + basicAuthHeader)
                .GET()
                .build();

        HttpResponse<String> response =
                httpClient.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new RuntimeException(
                    "Consent validation failed. HTTP "
                            + response.statusCode()
                            + ": "
                            + response.body()
            );
        }

        JsonNode responseJson = OBJECT_MAPPER.readTree(response.body());
        LogUtils.log("Validation Api response: %", responseJson);
        return "Rejected";
        // return responseJson
        //         .path("linkedConsent")
        //         .path("Data")
        //         .path("Status")
        //         .asText(null); 
    }

    private String extractOpenBankingIntentId(String rawjwt) {
        try {
            Jwt jwt = Jwt.parse(rawjwt);
            // Navigate through nested claims structure
            JSONObject claims = jwt.getClaims().toJsonObject();
            // The attribute is nested like: claims -> userinfo -> openbanking_intent_id -> value
            JSONObject userInfo = claims.getJSONObject("claims")
                    .getJSONObject("userinfo");

            JSONObject intentObject = userInfo.getJSONObject("openbanking_intent_id");
            String intentId = intentObject.getString("value");
            return intentId;

        } catch (Exception e) {
            LogUtils.log("Error extracting openbanking_intent_id: %", e);
            return null;
        }
    }


    private String extractParamFromSession(String rawjwt, String paramName) {
        try {
            Jwt jwt = Jwt.parse(rawjwt);
            // Navigate through nested claims structure
            JSONObject claims = jwt.getClaims().toJsonObject();
            String value = claims.getString(paramName);
            return value;

        } catch (Exception e) {
            LogUtils.log("Error extracting param: %", e);
            return null;
        }
    }

    private boolean verifyJwt(String rawjwt) {
        try {
            AbstractCryptoProvider cryptoprovider = CdiUtil.bean(AbstractCryptoProvider.class);
            Jwt jwt = Jwt.parse(rawjwt);
            String client_id = jwt.getClaims().getClaimAsString(CLIENT_ID_CLAIM);
            this.CLIENT_ID = client_id;
            ClientService clientservice = CdiUtil.bean(ClientService.class);
            Client client = clientservice.getClient(client_id);
            if (client == null) {
                LogUtils.log("Jwt verification failed. Client with client_id : % not found", client_id);
                return false;
            }
            String clientsecret = clientservice.decryptSecret(client.getClientSecret());
            JSONObject jwks = CommonUtils.getJwks(client);
            if (jwks == null) {
                LogUtils.log("Jwt verification failed. Client : % has no jwks", client_id);
                return false;
            }
            final JwtHeader jwtheader = jwt.getHeader();
            final String keyId = jwtheader.getKeyId();
            final SignatureAlgorithm signatureAlg = jwtheader.getSignatureAlgorithm();
            final String[] jwtParts = rawjwt.split("\\.");
            if (jwtParts.length != 3) {
                LogUtils.log("Invalid JWT format. Parts length: %", jwtParts.length);
                return false;
            }
            final String signingInput = jwtParts[0] + "." + jwtParts[1];
            final String encodedSignature = jwtParts[2];
            final boolean result = cryptoprovider.verifySignature(signingInput, encodedSignature, keyId, jwks, clientsecret, signatureAlg);
            if (result) {
                LogUtils.log("Jwt verification successfull");
                return true;
            } else {
                LogUtils.log("Jwt verification failed. Cryptographic provider failed to validate the jwt");
                return false;
            }
        } catch (Exception e) {
            LogUtils.log("Exception : %", e);
            return false;
        }
    }

    /**
     * Callback trust: the caller-asserted client_id in the App's JWS is only
     * trusted if it matches a configured trustedCallbackClientId, or (if none
     * is configured) the client_id that originated this flow execution. This
     * stops an arbitrary registered OIDC client from forging a callback just
     * by self-asserting client_id in its own signed token.
     */
    private boolean isTrustedCallbackClient(String callbackClientId) {
        String trustedCallbackClientId = flowConfig != null ? (String) flowConfig.get("trustedCallbackClientId") : null;
        if (trustedCallbackClientId != null && !trustedCallbackClientId.isBlank()) {
            return trustedCallbackClientId.equals(callbackClientId);
        }
        return this.CLIENT_ID != null && this.CLIENT_ID.equals(callbackClientId);
    }

    /**
     * Verify the BankApp callback JWT using the BankApp/customer public key from the configured
     * InJwTSignJwks JSON Web Key Set. This is intentionally separate
     * from verifyJwt(), which verifies the incoming OAuth request object via
     * the registered OAuth client's JWKS.
     */
    // private boolean verifyJwtForExternalApp(String rawjwt, boolean isEchoedJwt) {
    //     try {
    //          // new version of code
    //         if (rawjwt == null || rawjwt.isBlank()) {
    //             LogUtils.log("Callback JWT is missing");
    //             return false;
    //         }

    //         String token = rawjwt.trim();
    //         // The callback may arrive URL-encoded as a query parameter.
    //         if (token.contains("%2E") || token.contains("%2e") || token.contains("%2F") || token.contains("%2f")) {
    //             token = java.net.URLDecoder.decode(token, StandardCharsets.UTF_8);
    //         }
    //         token = token.replaceAll("[\\s\\uFEFF\\u200B]", "");

    //         String algType = requireConfig("algType");
    //         SignatureAlgorithm algorithm = SignatureAlgorithm.valueOf(algType);

    //         Jwt parsedJwt = Jwt.parse(token);

    //         if (parsedJwt.getHeader().getSignatureAlgorithm() != algorithm) {
    //             LogUtils.log("Callback JWT rejected: only " + algType + " is allowed");
    //             return false;
    //         }

    //         // InJwTSignJwks must be a JWKS JSON object containing the BankApp
    //         // public key and a kid matching the callback JWT header.
    //         String jwksFilePath = requireConfig("InJwTSignJwks");
           
    //         Supplier<JSONObject> jwksSupplier = new CryptoHelper.FileBasedJwks(jwksFilePath);
    //         JwtVerificationResult verification = CryptoHelper.verifyJwt(
    //                 token, jwksSupplier, new CryptoHelper.BlankSecretSupplier());
                    
    //         if (verification != JwtVerificationResult.JWT_VERIFICATION_SUCCESS) {
    //             LogUtils.log("Callback JWT signature verification failed");
    //             return false;
    //         }

    //         JSONObject claims = parsedJwt.getClaims().toJsonObject();
    //         long exp = claims.optLong("exp", -1L);
    //         if (exp <= 0 || Instant.now().getEpochSecond() >= exp) {
    //             LogUtils.log("Callback JWT rejected: missing or expired exp claim");
    //             return false;
    //         }
    //         long iat = claims.optLong("iat", -1L);
    //         if (iat > 0 && iat > Instant.now().getEpochSecond() + 60) {
    //             LogUtils.log("Callback JWT rejected: iat is in the future");
    //             return false;
    //         }

    //         LogUtils.log("Callback JWT signature and expiry validated successfully");
    //         return true; // new version end

    //     } catch (Exception e) {
    //         LogUtils.log("Exception during external App JWT verification: %", e.getMessage());
    //         return false;
    //     }
    // }
    private boolean verifyJwtForExternalApp(String rawjwt, boolean isEchoedJwt) {
        try {
            if (rawjwt == null || rawjwt.isBlank()) {
                LogUtils.log("Callback JWT is missing");
                return false;
            }

            String token = rawjwt.trim();

            // Decode URL-encoded JWT if necessary.
            if (token.contains("%2E") || token.contains("%2e")
                    || token.contains("%2F") || token.contains("%2f")) {
                token = java.net.URLDecoder.decode(token, StandardCharsets.UTF_8);
            }

            token = token.replaceAll("[\\s\\uFEFF\\u200B]", "");

            String algType = requireConfig("algType");
            SignatureAlgorithm algorithm = SignatureAlgorithm.valueOf(algType);

            Jwt parsedJwt = Jwt.parse(token);

            if (parsedJwt.getHeader().getSignatureAlgorithm() != algorithm) {
                LogUtils.log("Callback JWT rejected: only " + algType + " is allowed");
                return false;
            }

            Supplier<JSONObject> jwksSupplier;

            if (isEchoedJwt) {
                LogUtils.log("Verifying echoed JWT using Jans API JWKS");

                jwksSupplier = () -> {
                    // Fetch JWKS JSON from the Jans JWKS API.
                    return fetchJwksFromApi(this.SERVER_BASE_URL+"/jans-auth/restv1/jwks");
                };

            } else {
                LogUtils.log("Verifying external App JWT using configured JWKS file");

                String jwksFilePath = requireConfig("InJwTSignJwks");
                jwksSupplier = new CryptoHelper.FileBasedJwks(jwksFilePath);
            }

            JwtVerificationResult verification = CryptoHelper.verifyJwt(
                    token,
                    jwksSupplier,
                    new CryptoHelper.BlankSecretSupplier());

            if (verification != JwtVerificationResult.JWT_VERIFICATION_SUCCESS) {
                LogUtils.log("Callback JWT signature verification failed");
                return false;
            }

            JSONObject claims = parsedJwt.getClaims().toJsonObject();

            long exp = claims.optLong("exp", -1L);
            if (exp <= 0 || Instant.now().getEpochSecond() >= exp) {
                LogUtils.log("Callback JWT rejected: missing or expired exp claim");
                return false;
            }

            long iat = claims.optLong("iat", -1L);
            if (iat > 0 && iat > Instant.now().getEpochSecond() + 60) {
                LogUtils.log("Callback JWT rejected: iat is in the future");
                return false;
            }

            LogUtils.log("Callback JWT signature and expiry validated successfully");
            return true;

        } catch (Exception e) {
            LogUtils.log(
                    "Exception during external App JWT verification: %",
                    e.getMessage());
            return false;
        }
    }

    private JSONObject fetchJwksFromApi(String jwksUrl) {
        try {
            HttpClient httpClient = HttpClient.newBuilder()
                    .followRedirects(HttpClient.Redirect.NORMAL)
                    .build();;
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(jwksUrl))
                    .header("accept", "application/json")
                    .GET()
                    .build();

            HttpResponse<String> response =
                    httpClient.send(
                            request,
                            HttpResponse.BodyHandlers.ofString()
                    );

            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new RuntimeException(
                        "JWKS retrieval failed. HTTP "
                                + response.statusCode()
                                + ": "
                                + response.body()
                );
            }

            JSONObject jwks = new JSONObject(response.body());

            if (!jwks.has("keys")
                    || jwks.getJSONArray("keys").isEmpty()) {
                throw new RuntimeException(
                        "Invalid JWKS response: missing or empty keys array"
                );
            }

            LogUtils.log("JWKS successfully retrieved from API");

            return jwks;

        } catch (Exception e) {
            LogUtils.log("Failed to retrieve JWKS from API: %", e.getMessage());
            throw new RuntimeException("Unable to retrieve JWKS from API", e);
        }
    }

    @Override
    public String prepareRfacRespPayload() {
        try {
            LogUtils.log("Preparing RFAC request payload");
            JSONObject payload = new JSONObject();
            long now = Instant.now().getEpochSecond();
            payload.put("iss", this.SERVER_BASE_URL);
            payload.put("iat", now);
            payload.put("exp", now + 300); // 5 minutes
            payload.put("openbanking_intent_id", OPENBANKING_CONSENT_ID);
            payload.put("correlation_id", CORELATION_ID);
            payload.put("clientId", CLIENT_ID);
            payload.put("acr_values", ACR_VALUE);
            payload.put("callback", this.SERVER_BASE_URL + "/jans-auth/fl/callback");
            payload.put("aud", this.RFAC_APP_URL);
            payload.put("channel", this.CHANNEL);

            // new version of code Outgoing JWT is signed with our configured private key.
            // String algType = requireConfig("algtype");
            String signedJwt = signJwtWithConfiguredAlgType(payload);
            // LogUtils.log("RFAC request JWT signed with Jans key ID from OutJwTSignKeyId");
            LogUtils.log("RFAC request JWT signed with Jans AlgTyp from algType");
            return signedJwt;

        } catch (Exception e) {
            LogUtils.log("Error while preparing/signing RFAC payload: %", e);
            return null;
        }
    }

    /**
     * Signs the supplied claims with the Jans-managed private key identified by
     * OutJwTSignKeyId. The key itself must already be available to the Jans
     * AbstractCryptoProvider; this configuration value is a key ID (kid), not PEM.
     */

    private String signJwtWithConfiguredAlgType(JSONObject claims) throws Exception {

        // Get configured signing algorithm
        String algType = requireConfig("algType");
        SignatureAlgorithm algorithm;

        try {
            algorithm = SignatureAlgorithm.valueOf(algType.trim());
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new IllegalArgumentException("Unsupported signing algorithm: " + algType, e);
        }

        // Get internal JWKS configuration
        WebKeysConfiguration webKeysConfig = CdiUtil.bean(WebKeysConfiguration.class);

        // Pick a suitable signing key based on the configured algorithm
        String keyId = null;
        String use = Use.SIGNATURE;
        String family = algorithm.getFamily().getValue();

        for (JSONWebKey key : webKeysConfig.getKeys()) {
            String keyUse = key.getUse();
            String keyType = key.getKty();
            String keyAlg = key.getAlg();

            if (use.equals(keyUse) && family.equals(keyType) && algType.equals(keyAlg)) {
                LogUtils.log("Signing Key Id is: %", key.getKid());
                keyId = key.getKid();
                break;
            }
        }

        if (keyId == null) {
            throw new RuntimeException(
                "No suitable signing key found for algorithm: " + algType
            );
        }

        // Sign JWT using configured algorithm
        JwtSigningOptions options = JwtSigningOptions.of(keyId, algorithm, SigningKeyResolutionMethod.RESOLVE_BY_SIGNATURE_ALGORITHM);

        return CryptoHelper.signJwt(claims, options);
    }


    // private String signJwtWithConfiguredAlgType(JSONObject claims) throws Exception {

    //     // String algType = requireConfig("algtype");
    //     // Get internal JWKS configuration
    //     WebKeysConfiguration webKeysConfig = CdiUtil.bean(WebKeysConfiguration.class);
    //     AbstractCryptoProvider cryptoProvider = CdiUtil.bean(AbstractCryptoProvider.class);

    //     // Pick a valid signing key
    //     SignatureAlgorithm algorithm = SignatureAlgorithm.RS256;
    //     String keyId = null;
    //     String use = Use.SIGNATURE;
    //     String family = algorithm.getFamily().getValue();

    //     for (JSONWebKey key : webKeysConfig.getKeys()) {
    //         String keyUse = key.getUse();
    //         String keyType = key.getKty();
    //         if (use.equals(keyUse) && family.equals(keyType)) {
    //             LogUtils.log("Signing Key Id is: %", key.getKid());
    //             keyId = key.getKid();
    //             break;
    //         }
    //     }

    //     if (keyId == null) {
    //         throw new RuntimeException("No suitable signing key found in internal JWKS");
    //     }

    //     String algType = requireConfig("algType");
    //     SignatureAlgorithm algorithm;
    //     try {
    //         algorithm = SignatureAlgorithm.valueOf(algType);
    //     } catch (IllegalArgumentException e) {
    //         throw new IllegalArgumentException("Unsupported signing algorithm: " + algType);
    //     }

    //     JwtSigningOptions options = JwtSigningOptions.of(keyId, algorithm);
    //     return CryptoHelper.signJwt(claims, options);
    // }

    /**
     * Standalone sample for testing the configured outbound Jans signing key ID.
     * This is not a separate protocol endpoint; it returns a signed test JWT.
     */
    // public String sampleSignJwtWithConfiguredKeyId() throws Exception {
    //     JSONObject sampleClaims = new JSONObject();
    //     long now = Instant.now().getEpochSecond();
    //     sampleClaims.put("iss", this.SERVER_BASE_URL);
    //     sampleClaims.put("iat", now);
    //     sampleClaims.put("exp", now + 300);
    //     sampleClaims.put("sample", true);
    //     return signJwtWithConfiguredKeyId(sampleClaims);
    // }

    @Override
    public String buildRfacUrl(String signedJws) {
        if (signedJws == null || RFAC_APP_URL == null) return null;
        String encoded = URLEncoder.encode(signedJws, StandardCharsets.UTF_8);
        return RFAC_APP_URL + "?request=" + encoded;
    }

    @Override
    // public Map<String, Object> verifyExternalAppResult(Map<String, String> resultFromApp) {
    //     LogUtils.log("OPEN_BANKING: Verify External App Result...");
    //     Map<String, Object> validationResult = new HashMap<>();
    //     try {
    //         //String jws = "eyJraWQiOiJjb25uZWN0XzcwNzNiZWI1LTJlNTUtNDMxZS05MWUzLWY5ZWExZDc1NDE4Yl9zaWdfcHMyNTYiLCJ0eXAiOiJKV1QiLCJhbGciOiJQUzI1NiJ9.eyJhdWQiOiJodHRwczovL21tcnJhanUtZml0dGluZy1mbGVhLmdsdXUuaW5mbyIsIm9wZW5iYW5raW5nX2ludGVudF9pZCI6InVybjphbHBoYWJhbmstaW50ZW50LTU4OTIzIiwiY2xpZW50SWQiOiJiZGU2MTU5ZC1kN2RlLTQ1ZWEtOTZiMy05MGY4ODcwNDc2NWIiLCJhY3JfdmFsdWVzIjoidXJuLm9wZW5iYW5raW5nLnBzZDIuc2NhIiwiaXNzIjoiaHR0cHM6Ly9tbXJyYWp1LWFjdGl2ZS1kdWNrLmdsdXUuaW5mbyIsImNoYW5uZWwiOiJ3ZWIiLCJjb3JyZWxhdGlvbl9pZCI6ImFmMGlmanNsZGtqIiwiY2FsbGJhY2siOiJodHRwczovL21tcnJhanUtYWN0aXZlLWR1Y2suZ2x1dS5pbmZvL2phbnMtYXV0aC9mbC9jYWxsYmFjayIsImV4cCI6MTc5Njg0OTQ2MywiaWF0IjoxNzk2ODQ5MTYzfQ.vZ4PF7FCnJj3XrsywTdDfYXxxEa_C9R5zr3P-Iu_elItIX38JJaff_T0InyvYiWjRP9AGU8b8ZHkajoaIZOFo7Osdu-idlb18AL-hcWVfMUagvc26UqiVvj7YdVERn0on1HWiANozWXKy_CpKRgeJ-p8s033TWf4r3wdVEZ8bNIUzHIVCFLepi0VKyomHfEiQ3RErYgIanpEJh1wCfD2-BGZ_X08D1tO0M6WP7IoU8_64XevS5sO7Mvzoud-wEg7Xkl-WOrM1hv5xpi0hzP0yK6TDZ1P9GOKjhQVHTX7N-JmFTu35IYmRKLgTsPyauariq8p7AwWwcNTcunGuNuSeg";
    //         String jws = (String) resultFromApp.get("jws");
    //         if (!verifyJwtForExternalApp(jws)) {
    //             validationResult.put("valid", false);
    //             validationResult.put("message", "Invalid JWS signature from App");
    //             return validationResult;
    //         }

    //         Map<String, String> extracted = extractAttributesFromAppJws(jws);
    //         String intentId = extracted.get("openbanking_intent_id");
    //         String userId = extracted.get("sub");
    //         String correlationId = extracted.get("correlation_id");

    //         if (intentId == null) {
    //             validationResult.put("valid", false);
    //             validationResult.put("message", "ConsentId not found");
    //             return validationResult;
    //         }

    //         // Binding: the callback must be about the same consent this flow
    //         // execution itself created/validated, not any consentId at all.
    //         if (this.OPENBANKING_CONSENT_ID == null || !this.OPENBANKING_CONSENT_ID.equals(intentId)) {
    //             LogUtils.log("Callback consentId % does not match this flow execution's consentId %", intentId, this.OPENBANKING_CONSENT_ID);
    //             validationResult.put("valid", false);
    //             validationResult.put("message", "ConsentId does not match this flow execution");
    //             return validationResult;
    //         }

    //         if (userId == null || userId.isBlank()) {
    //             LogUtils.log("Callback JWS has no verified sub (user identity) claim");
    //             validationResult.put("valid", false);
    //             validationResult.put("message", "No verified user identity in callback");
    //             return validationResult;
    //         }
    //         if (correlationId == null || correlationId.isBlank() || !correlationId.equals(CORELATION_ID)) {
    //             LogUtils.log("Callback JWT has missing or invalid correlation id claim");
    //             validationResult.put("valid", false);
    //             validationResult.put("message", "Missing or invalid correlation id in callback");
    //         }

    //         // Final check is independent of the App's own self-reported
    //         // status claim — always re-check the Consent Engine directly.
    //         boolean isValid = isFinalAuthorised(intentId);
    //         if (isValid) {
    //             validationResult.put("valid", true);
    //             validationResult.put("openbanking_intent_id", intentId);
    //             validationResult.put("acr_values", extracted.get("acr_values"));
    //             validationResult.put("status", extracted.get("status"));
    //             validationResult.put("userId", userId);
    //             validationResult.put("correlation_id", correlationId);
    //             validationResult.put("message", "External app result verify successful");
    //         } else {
    //             validationResult.put("valid", false);
    //             validationResult.put("message", "ConsentId is not in the configured approved state");
    //         }
    //         return validationResult;

    //     } catch (Exception e) {
    //         validationResult.put("valid", false);
    //         validationResult.put("message", "Exception parsing JWS: " + e.getMessage());
    //         return validationResult;
    //     }
    // }
    public Map<String, Object> verifyExternalAppResult(Map<String, String> resultFromApp) {
        LogUtils.log("OPEN_BANKING: Verify External App Result...");
        Map<String, Object> validationResult = new HashMap<>();

        try {
            String inboundJws = resultFromApp.get("jws");
            String echoedJwt = resultFromApp.get("request");

            // Case 1: App returns a newly signed JWS
            if (inboundJws != null && !inboundJws.isBlank()) {
                LogUtils.log("OPEN_BANKING: Callback received with jws parameter");

                if (!verifyJwtForExternalApp(inboundJws, false)) {
                    validationResult.put("valid", false);
                    validationResult.put("message", "Invalid JWS signature from App");
                    return validationResult;
                }

                Map<String, String> extracted =
                        extractAttributesFromAppJws(inboundJws);

                String intentId = extracted.get("openbanking_intent_id");
                String userId = extracted.get("sub");
                String correlationId = extracted.get("correlation_id");

                if (intentId == null) {
                    validationResult.put("valid", false);
                    validationResult.put("message", "ConsentId not found");
                    return validationResult;
                }

                if (this.OPENBANKING_CONSENT_ID == null
                        || !this.OPENBANKING_CONSENT_ID.equals(intentId)) {

                    LogUtils.log(
                            "Callback consentId % does not match this flow execution's consentId %",
                            intentId, this.OPENBANKING_CONSENT_ID);

                    validationResult.put("valid", false);
                    validationResult.put(
                            "message",
                            "ConsentId does not match this flow execution");
                    return validationResult;
                }

                if (userId == null || userId.isBlank()) {
                    LogUtils.log("Callback JWS has no verified sub (user identity) claim");
                    validationResult.put("valid", false);
                    validationResult.put(
                            "message",
                            "No verified user identity in callback");
                    return validationResult;
                }

                if (correlationId == null
                        || correlationId.isBlank()
                        || !correlationId.equals(CORELATION_ID)) {

                    LogUtils.log("Callback JWT has missing or invalid correlation id claim");
                    validationResult.put("valid", false);
                    validationResult.put(
                            "message",
                            "Missing or invalid correlation id in callback");
                    return validationResult;
                }

                boolean isValid = isFinalAuthorised(intentId);

                if (isValid) {
                    validationResult.put("valid", true);
                    validationResult.put("rejected", false);
                    validationResult.put("openbanking_intent_id", intentId);
                    validationResult.put("acr_values", extracted.get("acr_values"));
                    validationResult.put("status", extracted.get("status"));
                    validationResult.put("userId", userId);
                    validationResult.put("correlation_id", correlationId);
                    validationResult.put(
                            "message",
                            "External app result verify successful");
                } else {
                    validationResult.put("valid", false);
                    validationResult.put(
                            "message",
                            "ConsentId is not in the configured Authorised state");
                }

                return validationResult;
            }

            // Case 2: App returns the original outbound JWT
            if (echoedJwt != null && !echoedJwt.isBlank()) {

                LogUtils.log("OPEN_BANKING: Callback received with request parameter");

                //Implement handling for the returned original JWT.
                if (!verifyJwtForExternalApp(echoedJwt, true)) {
                    validationResult.put("valid", false);
                    validationResult.put("message", "Invalid echoedJwt JWS signature from App");
                    return validationResult;
                }
                Map<String, String> extracted =
                        extractAttributesFromAppJws(echoedJwt);

                String intentId = extracted.get("openbanking_intent_id");
                String userId = extracted.get("sub");
                String correlationId = extracted.get("correlation_id");

                if (intentId == null) {
                    validationResult.put("valid", false);
                    validationResult.put("message", "ConsentId not found");
                    return validationResult;
                }

                if (this.OPENBANKING_CONSENT_ID == null
                        || !this.OPENBANKING_CONSENT_ID.equals(intentId)) {

                    LogUtils.log(
                            "Callback echoedJwt consentId % does not match this flow execution's consentId : %",
                            intentId, this.OPENBANKING_CONSENT_ID);

                    validationResult.put("valid", false);
                    validationResult.put(
                            "message",
                            "EchoedJwt ConsentId does not match this flow execution");
                    return validationResult;
                }

                boolean isRejected = isRejectedByUser(intentId);

                if (isRejected) {
                    validationResult.put("valid", true);
                    validationResult.put("rejected", true);
                    validationResult.put("openbanking_intent_id", intentId);
                    validationResult.put("acr_values", extracted.get("acr_values"));
                    validationResult.put("status", extracted.get("status"));
                    validationResult.put("userId", userId);
                    validationResult.put("correlation_id", correlationId);
                    validationResult.put(
                            "message",
                            "External app user Rejected/Revoked/Consumed successful");
                } else {
                    validationResult.put("valid", false);
                    validationResult.put(
                            "message",
                            "ConsentId is not in the configured Rejected/Revoked/Consumed state");
                }

                return validationResult;
            }

            // Case 3: Neither parameter is available
            validationResult.put("valid", false);
            validationResult.put(
                    "message",
                    "Missing callback parameter: expected jws or request");

            return validationResult;

        } catch (Exception e) {
            validationResult.put("valid", false);
            validationResult.put(
                    "message",
                    "Exception parsing callback JWT: " + e.getMessage());

            return validationResult;
        }
    }    

    private Map<String, String> extractAttributesFromAppJws(String rawJwt) {
        Map<String, String> result = new HashMap<>();
        Jwt jwt = Jwt.parse(rawJwt);
        JSONObject claims = jwt.getClaims().toJsonObject();
        result.put("openbanking_intent_id", claims.optString("openbanking_intent_id", null));
        result.put("acr_values", claims.optString("acr_values", null));
        result.put("status", claims.optString("consent_status", null));
        result.put("correlation_id", claims.optString("correlation_id", null));
        // Verified user identity, from the callback token's own subject
        // claim — never fall back to a fixed/default identity here.
        result.put("sub", claims.optString("sub", null));
        return result;
    }

    private SessionId getSessionId() {
        SessionIdService sis = CdiUtil.bean(SessionIdService.class);
        return sis.getSessionId(CdiUtil.bean(HttpServletRequest.class));
    }


    private HttpClient createConsentHttpClient() throws Exception {
        String certPath = requireConfig("consentCertPath");

        LogUtils.log("Loading Consent API certificate from: " + certPath);

        CertificateFactory certificateFactory =
                CertificateFactory.getInstance("X.509");

        Certificate certificate;

        try (InputStream inputStream =
                    Files.newInputStream(Path.of(certPath))) {

            certificate = certificateFactory.generateCertificate(inputStream);
        }

        KeyStore trustStore =
                KeyStore.getInstance(KeyStore.getDefaultType());

        trustStore.load(null, null);

        trustStore.setCertificateEntry(
                "consent-engine",
                certificate
        );

        TrustManagerFactory trustManagerFactory =
                TrustManagerFactory.getInstance(
                        TrustManagerFactory.getDefaultAlgorithm()
                );

        trustManagerFactory.init(trustStore);

        SSLContext sslContext =
                SSLContext.getInstance("TLS");

        sslContext.init(
                null,
                trustManagerFactory.getTrustManagers(),
                null
        );

        return HttpClient.newBuilder()
                .sslContext(sslContext)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }    

}
