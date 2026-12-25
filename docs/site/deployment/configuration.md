---
sidebar_position: 3
---

# Configuration reference

The connector reads its settings from environment variables when it starts.

| Method | Where to set a variable |
|---|---|
| Helm | The chart value in the table |
| Kubernetes Operator | `spec.env` of the `Connector` resource, or `spec.secretRefs` for a value from the Secret |

<!-- ilm:parameters -->

| Variable | Default | Helm chart value | Description |
|---|---|---|---|
| `JDBC_URL` | none, required | set from `database.*` | JDBC URL of the PostgreSQL database |
| `JDBC_USERNAME` | none, required | `existingSecret`, key `username` | User of the database |
| `JDBC_PASSWORD` | none, required | `existingSecret`, key `password` | Password of the database user |
| `ENCRYPTION_KEY` | a public default, always set your own | `existingSecret`, key `encryption_key` | Protects the stored activation codes. Set it before the first start and [never change it](index.md#2-create-the-secret) |
| `LOGGING_LEVEL_COM_OTILM` | `INFO` | `logging.level` | Level of the log lines of the connector: `TRACE`, `DEBUG`, `INFO`, `WARN` or `ERROR` |
| `TOKEN_DELETE_ON_REMOVE` | `false` | `tokenDelete` | Whether deleting a `Token` of Cryptography Provider v1 also deletes its [keystore](../operations.md#remove-a-token) from the database |
| `DB_SCHEMA` | `softcp` | `additionalEnv.variables` | Schema of the connector in the database |
| `PORT` | `8080` | `service.port` | Port the connector listens on |
| `JAVA_OPTS` | empty | `javaOpts` | Options of the Java virtual machine, such as `-Xmx512m` |

<!-- /ilm:parameters -->

## Set a variable that has no chart value

Add it to `additionalEnv.variables`:

```yaml
additionalEnv:
  variables:
    - name: DB_SCHEMA
      value: softcp_test
```

## Database credentials in the chart values

Without `existingSecret`, the chart creates the Secret `software-cryptography-provider-secret` from `database.username`, `database.password` and `encryptionKey`. Helm then keeps these values in its release history, so prefer your own Secret. Your Secret must have another name than this one.

To move an installation to your own Secret, copy the encryption key that it uses. If it never had one, leave out `encryption_key`: the connector must keep its default key to read the stored activation codes.
