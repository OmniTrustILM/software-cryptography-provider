---
sidebar_position: 1
---

# Software Cryptography Provider

The Software Cryptography Provider lets the platform generate and use cryptographic keys without a hardware security module (HSM). It keeps the keys in encrypted PKCS#12 keystores in its own PostgreSQL database.

> **Use it for development and testing.** The keys are protected only by software: whoever holds a copy of the database and the encryption key can read them. For keys that need the protection of hardware, use the [PKCS#11 Cryptography Provider](https://docs.otilm.com/docs/certificate-key/integration-guides/pkcs11-cryptography-provider).

## How it works

| Term | Meaning |
|---|---|
| Keystore | A PKCS#12 file in the database of the connector. It holds the keys of one token |
| Activation code | The password of a keystore. You choose it when you create the token |
| Encryption key | A setting of the connector. It protects the activation codes that the connector stores |
| `Token` | The object in the platform that stands for one keystore. It names the keystore and carries its activation code |

One connector can hold many tokens, each with its own activation code.

## What you can do

| Function | Details |
|---|---|
| Generate key pairs | See [Supported keys](#supported-keys) |
| Import keys | Key pairs of the supported algorithms, from a file |
| Export keys | Only keys that were created or imported as exportable, protected by a password |
| Sign and verify | Data, or a digest that the caller computed. Digests need an RSA or ECDSA key |
| Encrypt and decrypt | With RSA keys |
| Generate random data | Up to 32,768 bytes per request |
| Onboard existing keys | Keys that are in the keystore but not in the inventory of the platform |
| Destroy keys | Removes the key from the keystore |

## Supported keys

| Algorithm | Parameters | Signature | Encryption |
|---|---|---|---|
| RSA | 1024, 2048 or 4096 bits | PKCS#1 v1.5 or PSS, with SHA-256, SHA-384 or SHA-512 | PKCS#1 v1.5, or OAEP with SHA-1, SHA-256, SHA-384 or SHA-512 |
| ECDSA | `secp192r1`, `secp224r1`, `secp256r1`, `secp384r1`, `secp521r1` | SHA-256, SHA-384 or SHA-512 | – |
| ML-DSA | ML-DSA-44, ML-DSA-65, ML-DSA-87 | Yes | – |
| SLH-DSA | SHA-2, security categories 1, 3 and 5, fast or small signatures | Yes | – |
| Falcon | Falcon-1024 | Yes | – |
| ML-KEM | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | – | – |

ML-KEM keys can be created, imported and exported, but the connector offers no operation with them. A 1024-bit RSA key is too short for PSS and OAEP with SHA-512.

## What it does not do

- It does not support symmetric keys.
- It does not enforce that a key is not exportable outside the connector. Whoever can open the keystore can copy every key in it.
- It does not hold many keys in one token well. Each new key makes the next one slower to create, so [spread them over several tokens](operations.md#keep-tokens-small).

## Interface versions

The connector serves two versions of the Cryptography Provider interface over the same keystores:

| Version | Use |
|---|---|
| [Cryptography Provider v2](https://docs.otilm.com/docs/certificate-key/connectors/provider-interfaces/cryptography-provider-v2) | The default, described in this documentation. Import, export and onboarding of keys need it |
| [Cryptography Provider v1](https://docs.otilm.com/docs/certificate-key/connectors/provider-interfaces/cryptography-provider), kind `SOFT` | Deprecated. Only for [tokens that were created on it](integration-guide.md#tokens-of-cryptography-provider-v1) |

## Where to start

1. [Prepare the database and the Secret](deployment/index.md), and deploy the connector.
2. [Create a token and a first key](integration-guide.md) in the platform.
3. Read [Operate the connector](operations.md) before others depend on its keys.
