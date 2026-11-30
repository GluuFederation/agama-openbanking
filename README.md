# Agama Open Banking Project

This project provides an **Agama authentication flow for Open Banking** using the Janssen Server / Gluu Flex Agama Framework.

The project integrates Open Banking consent management with the authorization flow. It allows the Agama flow to validate an Open Banking consent and use the consent status as part of the authorization journey.

## Where To Deploy

The project can be deployed to any IAM server that runs an implementation of the **Agama Framework**, such as:

* [Janssen Server](https://docs.jans.io/)
* [Gluu Flex](https://gluu.org/)

The project is designed to work with the Janssen Server Auth Server and its Agama Framework.

---

## How To Deploy

Deployment of an Agama project generally involves the following steps:

1. Download or build the `.gama` package.
2. Add the `.gama` package to the IAM server.
3. Configure the project.
4. Test the flow using an OpenID Connect authorization request.

### Prerequisites

Before deploying this project, ensure the following components are available:

* Janssen Server or Gluu Flex
* Open Banking Consent Engine
* Valid Open Banking API credentials
* Network connectivity between the IAM server and the Open Banking APIs

For a production environment, the Open Banking APIs should use a certificate trusted by the Java runtime / IAM server.

---

## Download The Project

The project is bundled as an `.gama` package.

You can deploy the project using the Janssen Server TUI, Admin UI.

If the project is available through the Janssen Server community projects list, it can also be downloaded and deployed directly using the TUI.

---

## Add The Project To The Server

The Janssen Server provides multiple methods for deploying an Agama project.

For example, using the Janssen Server TUI:

1. Open the Janssen Server TUI.
2. Navigate to the Agama / Community Projects section.
3. Locate the agama-openbanking project.
4. Download and deploy the project.
5. Configure the project parameters.

The project can also be deployed through the appropriate Admin UI.

---

# Configure The Project

The Open Banking Agama flow uses the following configuration parameters.

Example configuration:

```json
{
    "consentBaseUrl": "<CONSENT_ENGINE_BASE_URL>",
    "consentBasePath": "/internal/api/",
    "rfacAppUrl": "<RFAC_APP_URL>",
    "consentApiBasicAuth": "<>",
    "channel":"<WEB_OR_APP>",
    "OutJwTSignKeyId": "<PRIVATE_KEY_ID>",
    "InJwTSignJwks": "<PPUBLIC_JWKS_JSON_PATH>",
    "consentStatusForAuthorise": "AwaitingAuthorisation",
    "consentStatusForApproved": "Authorised",
    "consentStatusFailures": "Rejected, Revoked"
}
```

## Configuration Parameters

| Parameter | Required | Description |
|---|---|---|
| `consentBaseUrl` | Yes | Base URL of the Open Banking Consent Engine. |
| `consentBasePath` | No | Optional base path used to construct the consent validation URL. If not configured or left blank, the default path `/internal-consent/consent/` is used. |
| `rfacAppUrl` | Yes | URL of the RFAC application used during the Open Banking authorization flow. |
| `consentApiBasicAuth` | Yes | Basic authentication credential used when communicating with the Consent Engine API, if required by the environment. |
| `channel` | No | Defines the channel type, either WEB or APP.|
| `OutJwTSignKeyId` | Yes | Private key ID to sign outgoing JWTs. |
| `InJwTSignJwks` | Yes | Public JWKS JSON Path used to verify incoming JWT signatures. ie. `/opt/jans/jetty/jans-auth/custom/test_jwks.json` |
| `consentStatusForAuthorise` | Yes | Consent status indicating that the consent is awaiting authorization. Defaults to `AwaitingAuthorisation` in the example configuration. |
| `consentStatusForApproved` | Yes | Consent status indicating that the consent has been authorized. Defaults to `Authorised` in the example configuration. |
| `consentStatusFailures` | Yes | Comma-separated list of consent statuses considered failures, such as `Rejected` and `Revoked`. |

[**N.B.:**] The `channel` parameter can be passed as a request parameter using `channel=`. If it is not provided, the default value configured in the configuration parameter will be used.

## Certificate Configuration

If the Consent Engine uses a self-signed certificate or a private CA, configure the certificate path using:

```json
{
    "isConsentCertPath": "true",
    "consentCertPath": "/opt/jans/crts/consent-engine-cert.pem"
}
```

When `isConsentCertPath` is `false`, the `consentCertPath` value is not used.

or add your crt to java trust store.

# Consent Validation

After receiving the `ConsentId`, the flow validates the consent using:

```text
GET /internal-consent/api/{consentId}
```

For example:

```text
GET /internal-consent/api/example-consent-id
```

The flow checks the returned consent status.

The expected status during the authorization process is:

```text
AwaitingAuthorisation
```

Conceptually:

```text
ConsentId
    |
    v
Consent Engine
    |
    v
Consent Status
    |
    +-- AwaitingAuthorisation --> Continue
    |
    +-- Other status -----------> Stop / Error
```

---

# Authorization Request

The next stage of the project associates the Open Banking intent/consent with the OAuth 2.0 / OpenID Connect authorization request.

The authorization request needs to provide request object in `request` param the Agama flow with the Open Banking intent identifier so that the flow can validate the correct consent.
Also send channel type `web` or `app` as a param named `channel`.



The Agama flow can then retrieve the intent ID and validate the corresponding consent.


# Sequence Diagram

The following sequence diagram illustrates the Open Banking authorization journey, from generating the Request Object (RO) and invoking the hybrid authorization flow to consent approval, authorization-code exchange, and access to account or payment APIs.

```mermaid
sequenceDiagram
    title TPP to First Party Mobile App
    autonumber

    box rgb(220,235,255) Mobile Device
        participant TPP as TPP
        participant App as First Party Mobile App
    end

    box rgb(220,255,220) Gluu Flex
        participant Auth as Auth Server
        participant Agama as Agama Flow
    end

    box rgb(240,240,240) Core Systems
        participant Consent as Consent Engine
        participant IDP as First Party IDP
        participant APIs as Resource APIs
    end

    TPP->>TPP: Generate Request Object (RO) using OBIE keys
    TPP->>App: Invoke hybrid flow and RO using TPP-to-app redirection

    App->>Auth: Invoke /authz as UserAgent<br/>acr = urn:openbanking:psd2:sca
    Note over App,Auth: Route according to requested ACR,<br/>including urn:openbanking:psd2:ca where applicable

    Auth->>Auth: Validate authorization request and Request Object

    alt Request Object or authorization request is invalid
        Auth-->>App: Return standard OIDC error
        App->>App: Display error on screen
    else Request is valid
        Auth->>Agama: Invoke flow urn:openbanking:psd2.sca

        Agama->>Consent: Check consent status and type<br/>(account or payment)
        Consent-->>Agama: Return consent status and type

        alt Consent is in an invalid state
            Agama-->>App: Return error for display
            App->>App: Display error on screen
        else Consent is valid
            Agama-->>App: Return RFAC signed JWS<br/>(Consent Object and SCA/Login callbacks)

            App->>IDP: Initiate user authentication
            IDP-->>App: Return authentication result

            alt Authentication failed or account is locked
                App->>App: Display authentication error
            else Authentication successful
                App->>Consent: Load consent details and available accounts
                Consent-->>App: Return consent details and accounts
                App->>App: Display consent screen to user

                alt Consent becomes invalid
                    App->>App: Display consent error
                else Consent is valid
                    App->>App: User approves or rejects consent

                    alt User rejects consent
                        App->>Agama: Return signed JWS to callback with ConsentID<br/>or rejection error
                        Agama->>Consent: Check rejected consent status,<br/>type, and UserId
                        Consent-->>Agama: Return consent status
                        Agama-->>App: Return consent failure
                        App->>TPP: Initiate app-to-TPP flow
                        TPP->>TPP: Display rejection error to customer
                    else User approves consent
                        App->>Agama: Return to Agama callback with success<br/>and signed JWS containing ConsentID<br/>and authentication type
                        Agama->>Consent: Verify authorized status,<br/>consent type, and UserId
                        Consent-->>Agama: Return authorization status

                        Agama-->>Auth: Return ConsentId, AuthType, and success
                        Auth->>Auth: Prepare authorization code,<br/>ID Token, and redirect URL for hybrid flow
                        Auth-->>App: Return code, ID Token, and redirect URL
                        App->>TPP: Initiate app-to-TPP flow with code,<br/>ID Token, and redirect URL

                        TPP->>Auth: Exchange authorization code for tokens
                        Auth-->>TPP: Return Access Token, ID Token,<br/>and Refresh Token according to scopes
                        TPP->>APIs: Invoke Accounts or Payments APIs<br/>using Access Token
                        APIs-->>TPP: Return API response
                    end
                end
            end
        end
    end
```


# Flows In The Project

The project contains the main Open Banking authentication flow.

| Qualified Name                    | Description                           |
| --------------------------------- | ------------------------------------- |
| `urn.openbanking.psd2.sca` | Main Open Banking authorization flow. |

The exact qualified flow name should be confirmed from the deployed `project.json` / Agama project configuration.

---

## `urn.openbanking.psd2.sca`

This is the main flow responsible for integrating Open Banking consent validation with the Jans authorization process.

The flow is responsible for:

1. Receiving the Open Banking authorization request.
2. Obtaining the Open Banking intent/consent identifier.
3. Validating the consent with the Consent Engine.
4. Checking the consent status.
5. Continuing the authorization process when the consent is valid.
6. Returning an authorization result to the relying party.

---

# Test The Flow

Use an OpenID Connect relying party, to invoke the authorization endpoint.

The Jans Auth Server uses the `acr_values` parameter to identify the authentication method / Agama flow.

Sample Request Object JWT

```
{
  "aud": "https://mock-identity-provider.example.com",
  "iss": "https://mock-identity-provider.example.com",
  "response_type": "code id_token",
  "client_id": "mock-client-id-123456",
  "redirect_uri": "https://mock-client.example.com/callback",
  "scope": "openid accounts",
  "state": "mock-state-123456",
  "nonce": "mock-nonce-789012",
  "max_age": 86400,
  "claims": {
    "userinfo": {
      "openbanking_intent_id": {
        "value": "mock-consent-id-123456",
        "essential": "true"
      }
    },
    "id_token": {
      "openbanking_intent_id": {
        "value": "mock-consent-id-123456",
        "essential": "true"
      },
      "acr": {
        "essential": "true",
        "value": "mock_openbanking_sca"
      }
    }
  },
  "iat": 1796069410,
  "exp": 1796069710,
  "jti": "mock-jwt-id-123456"
}
```

Sample: Sending a JWT from Agama to the App
```
{
  "iss": "https://mock-identity-provider.example.com",
  "iat": 1796069410,
  "exp": 1796069710,
  "openbanking_intent_id": "mock-consent-id-123456",
  "correlation_id": "mock-correlation-id-789012",
  "clientId": "mock-client-id-123456",
  "acr_values": "mock_openbanking_sca",
  "callback": "https://mock-identity-provider.example.com/jans-auth/fl/callback",
  "aud": "https://mock-rfac-app.example.com",
  "channel": "WEB"
}
```
Sample: Receiving a JWT from the App in Agama

```
{
  "openbanking_intent_id": "mock-consent-id-123456",
  "correlation_id": "mock-correlation-id-789012",
  "clientId": "mock-client-id-123456",
  "aud": "https://mock-gluuflex.example.com",
  "channel": "WEB",
  "acr_values": "mock_openbanking_sca",
  "iss": "https://mock-channel.example.com",
  "exp": 1790953064,
  "iat": 1790952764,
  "sca": "mfa"
}
```

# Troubleshooting

## `PKIX path building failed`

If the Agama flow reports an error similar to:

```text
javax.net.ssl.SSLHandshakeException:
PKIX path building failed
```

the Java runtime does not trust the certificate presented by the Consent Engine.

Verify:

1. The Consent Engine certificate is valid.


---

## `JWT Parameter Handling`

The Agama flow uses different request parameters to receive JWTs depending on the stage of the authentication process.

### 1. Initial Agama Flow Invocation

When invoking the Agama flow, the JWT must be passed through the `request` query parameter.

```text
request=<JWT>
```
Also pass channel type `web` or `app` through the `channel` query parameter.

### 2. RFAC Callback to Agama

* When RFAC redirects or calls back to the Agama flow, the JWT must be passed through the `jws` query parameter.

```text
jws=<JWT>
```
* The correlation ID should be included in the JWT.

**Note:** The parameter names are important and must be used as specified to ensure the Agama flow correctly handles the JWT at each stage.


# Customize The Project

This project can be customized to support different Open Banking authorization journeys.

Possible customizations include:

* Authentication methods.
* Consent validation rules.
* Open Banking permissions.
* Consent status handling.
* TPP/OIDC client integration.
* Request Object processing.
* RFAC integration.
* User interface.
* Error handling.
* Bank-specific API integrations.

The project can also be extended with additional Agama sub-flows as the Open Banking implementation evolves.

---

# License

This project is licensed under the terms of the license included in this repository.
