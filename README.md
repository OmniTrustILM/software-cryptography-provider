# Software Cryptography Provider

> This repository is part of the commercial open-source project ILM. You can find more information about the project at the [ILM](https://github.com/OmniTrustILM/ilm) repository, including the contribution guide.

Software Cryptography Provider implements the Cryptography Provider v2 interface and, for existing tokens, the deprecated v1 interface with the following `Function Group` and `Kind`:

| Function Group          | Kind   |
|-------------------------|--------|
| `Cryptography Provider` | `SOFT` |

Software Cryptography Provider implements cryptographic key management function based on the software keystore managed data. Therefore, it is not recommended to use this provider for the production environment, where you require higher protection of the cryptographic keys. The Software Cryptography Provider is intended for the development and testing purposes.

Software Cryptography Provider `Connector` allows you to perform the following operations:
- Manage Token instances
- Manage cryptographic Keys
- Request cryptographic operations like encryption, decryption, signing, verification

## Database requirements

Software Cryptography Provider `Connector` requires the PostgreSQL database to store the data. (at least version 12)

## Supported key algorithms

Software Cryptography Provider `Connector` supports the following asymmetric algorithms:

| Algorithm | Type       | Key Properties                                                                                                                                        |
|-----------|------------|-------------------------------------------------------------------------------------------------------------------------------------------------------|
| `RSA`     | Asymmetric | Key lengths `1024`, `2048`, `4096`                                                                                                                    |
| `ECDSA`   | Asymmetric | Named curves `secp192r1`, `secp224r1`, `secp256r1`, `secp384r1`, `secp521r1`                                                                          |
| `FALCON`  | Asymmetric | Degree `1024`. Degree `512` only through the v1 interface                                                                                             |
| `ML-DSA`  | Asymmetric | Lattice-based and the primary signature algorithm standardised by NIST - [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)         |
| `SLH-DSA` | Asymmetric | Stateless hash-based signature algorithm standardised by NIST - [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf)                  |
| `ML-KEM`  | Asymmetric | Lattice-based and the primary key encapsulation mechanism standardised by NIST - [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) |

> Note: Symmetric keys are not supported by this `Connector`.

## Interfaces

Software Cryptography Provider implements the [Cryptography Provider interfaces](https://github.com/OmniTrustILM/interfaces). For V2 signing and verification, it offers the algorithms supported by the addressed key and honours the selected algorithm, and every signing key it creates or imports over V2 is one it can sign with. V2 encryption and decryption use the reserved `encryptionAlgorithm` attribute to select an RSA profile supported by the addressed key. OAEP profiles fix the message hash, matching MGF1 hash, and empty label. See the [ILM documentation](https://docs.otilm.com) for more information.

## Docker container

Software Cryptography Provider `Connector` is provided as a Docker container. Use the `hub.omnitrustregistry.com/ilm/software-cryptography-provider:tagname` to pull the required image from the repository. The [configuration reference](docs/site/deployment/configuration.md) lists its environment variables.

## Documentation and deployment

| Path | Contents |
|---|---|
| [`docs/site`](docs/site/overview.md) | User documentation: overview, deployment, integration guide, operation and troubleshooting |
| [`docs/postman`](docs/postman/README.md) | Postman collection to try the API of a locally running connector |
| [`deploy/charts/software-cryptography-provider`](deploy/charts/software-cryptography-provider/README.md) | Helm chart |
| [`deploy/operator`](deploy/operator/README.md) | `Connector` resource for the ILM operator |
| [`connector.yaml`](connector.yaml) | Connector descriptor |
