---
sidebar_position: 3
---

# Integration guide

Create a token and a first key in the platform.

## Before you begin

You need the connector, [deployed](deployment/index.md), registered as a v2 connector and approved.

## 1. Create the `Token`

Create a [`Token`](https://docs.otilm.com/docs/certificate-key/concept-design/core-components/token) that uses the connector, with these attributes:

| Attribute | Description |
|---|---|
| Token options | Shown only when the connector already has a keystore. Choose `Create new Token` for a new one |
| New Token name | Name of the keystore, unique in the connector. Start with a letter, and use only letters, digits and single underscores, such as `test_keys`. It cannot end with an underscore |
| Token activation code | Password of the keystore. Choose a long random value and keep it: it cannot be changed or recovered |

A new `Token` is `Disconnected` at first: the connector creates the keystore together with the first key.

## 2. Create the `Token Profile`

Create a [`Token Profile`](https://docs.otilm.com/docs/certificate-key/concept-design/core-components/token-profile) for the `Token`. Select what its keys may be used for, such as signing and verification. The connector asks for no further attributes.

## 3. Create a key

Create a [`Key`](https://docs.otilm.com/docs/certificate-key/concept-design/core-components/key) in the `Token Profile`. For a first test, choose `ECDSA` with the curve `secp256r1`:

| Attribute | Required | Description |
|---|---|---|
| Cryptographic Key Alias | No | Name of the key in the keystore. It must be unique in the token, regardless of upper and lower case |
| Cryptographic Key Algorithm | Yes | `RSA`, `ECDSA`, `FALCON`, `ML-DSA`, `SLH-DSA` or `ML-KEM`. The connector refuses the other values in the list |
| RSA Key Size | For RSA | 1024, 2048 or 4096 bits |
| Named Curve | For ECDSA | The elliptic curve |
| NIST Security Category | For ML-DSA, SLH-DSA and ML-KEM | The security strength, which selects the parameter set |
| Signature generation mode | For SLH-DSA | `FAST` for faster signing, `SMALL` for smaller signatures |
| Exportable | Yes | Whether the key may be exported later. It cannot be changed |

Enable the key before you use it.

## 4. Test the key

Use the key with the [Cryptographic Operations API](https://docs.otilm.com/api/core-cryptographic-operations), or create a certificate request with it. The status of the `Token` is now `Connected`.

If a step fails, see [Troubleshooting](troubleshooting.md).

## Import, export and onboard keys

These tasks work as for every provider that supports them:

- [Import and export keys](https://docs.otilm.com/docs/certificate-key/quick-start/key-management/import-and-export-keys)
- [Onboard keys from key storage](https://docs.otilm.com/docs/certificate-key/quick-start/key-management/onboard-keys-from-key-storage)

## Connect to an existing keystore

A keystore stays in the database when you delete its `Token` in the platform. To use it again:

1. Create a `Token` and choose `Select existing Token`.
2. Select the keystore, and enter its activation code.
3. Create a `Token Profile`.
4. [Onboard the keys](https://docs.otilm.com/docs/certificate-key/quick-start/key-management/onboard-keys-from-key-storage).

## Tokens of Cryptography Provider v1

A `Token` that was created on Cryptography Provider v1 stays on v1, and so do its keys: the platform cannot move them to v2. It keeps working while the v1 registration of the connector exists.

To use import, export and onboarding, create a new `Token` on the v2 connector and create new keys in it.
