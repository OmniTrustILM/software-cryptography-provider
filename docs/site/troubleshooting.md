---
sidebar_position: 5
---

# Troubleshooting

Start with the log of the connector. With Helm:

```bash
kubectl -n ilm logs deployment/software-cryptography-provider-deployment
```

With the Kubernetes Operator:

```bash
kubectl -n ilm logs deployment/software-cryptography-provider
```

## The connector does not start

| Symptom | Cause | Solution |
|---|---|---|
| The pod is in `CreateContainerConfigError` | The Secret is missing, or it has no `username` or `password`. With the Kubernetes Operator, also when it has no `encryption_key` | [Create the Secret](deployment/index.md#2-create-the-secret) in the namespace of the connector |
| The log says that the connection was refused or timed out | The connector does not reach the database | Check the address and the port. With Helm, check that `global.database.pgBouncer.enabled` is `false` if you do not use PgBouncer |
| The log says that the password authentication failed | The credentials in the Secret are wrong | Correct the Secret and restart the pod |
| The log says that the permission was denied | The database user may not create the schema | Make it the owner of the database, or grant it `CREATE` on the database |
| The pod runs but never becomes ready | The database became unreachable | Read `/v2/health` and restore the database |
| The log says that `ENCRYPTION_KEY` is not set | The Secret has no key `encryption_key`, or its name is misspelled. With Helm, the connector then starts with the public default key | If the connector has no tokens yet, correct the Secret and restart the pod. Otherwise see [Configuration](deployment/configuration.md#database-credentials-in-the-chart-values) |

## The platform does not reach the connector

| Symptom | Cause | Solution |
|---|---|---|
| The connector is offline in the platform | The URL is wrong, or a NetworkPolicy blocks ILM Core | Check the URL, and admit the pods of ILM Core |
| The `Connector` resource reports a failed registration with `404` | `/api` is missing in `platformUrl` | Add it and apply the resource again |

## A token or a key does not work

| Symptom | Cause | Solution |
|---|---|---|
| A new `Token` is `Disconnected` | Its keystore does not exist yet | Create the first key |
| An existing `Token` is `Disconnected`, and the detail says that the code does not open the token | The activation code is wrong, or the name belongs to a keystore of another token | Correct the code, or choose another name |
| All tokens fail after the encryption key was changed | The connector cannot read the stored activation codes | Restore the previous encryption key |
| A key cannot be created, because its algorithm is not supported | `AES`, `CRYSTALS-Dilithium`, `SPHINCS+` or `Unknown` was selected | Choose one of the [supported algorithms](overview.md#supported-keys) |
| Creating a key takes very long or fails with a timeout | The token holds too many keys | [Use another token](operations.md#keep-tokens-small) |
| A key cannot be exported | It was not created or imported as exportable | Create a new key, and turn on **Exportable** |
| Encryption fails for longer data | RSA encrypts only one short block: with a 2048-bit key, 245 bytes with PKCS#1 v1.5 and 190 bytes with OAEP and SHA-256 | Encrypt less data, or encrypt a symmetric key and use that key for the data |
