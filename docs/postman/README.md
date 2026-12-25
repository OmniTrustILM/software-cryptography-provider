# Postman collection

Try the API of the connector by hand, without the platform: create a token and a key pair, sign and verify, encrypt and decrypt, import and export a key, and destroy the created key pair again.

| File | Content |
|---|---|
| `software-cryptography-provider.postman_collection.json` | The requests, in four folders |
| `software-cryptography-provider.postman_environment.json` | The variables, with test values only |

The collection covers version 2 of the Cryptography Provider interface.

## 1. Start the connector and a database

```sh
docker network create softcp
```

```sh
docker run -d --rm --name softcp-db --network softcp \
  -e POSTGRES_DB=softcp -e POSTGRES_USER=softcp -e POSTGRES_PASSWORD=local-test \
  postgres:18-alpine
```

```sh
docker run -d --name softcp-connector --network softcp --restart on-failure \
  -p 127.0.0.1:8080:8080 \
  -e JDBC_URL=jdbc:postgresql://softcp-db:5432/softcp \
  -e JDBC_USERNAME=softcp -e JDBC_PASSWORD=local-test -e ENCRYPTION_KEY=local-test-key \
  hub.omnitrustregistry.com/ilm/software-cryptography-provider:1.5.0
```

The connector listens on `http://localhost:8080` after a few seconds. The database is lost when its container stops. To try your own build, use the tag of your image.

## 2. Set the variables

Import both files into Postman and select the environment. The defaults work for the containers above.

| Variable | Purpose |
|---|---|
| `connectorUrl` | Address of the connector |
| `tokenCode` | Activation code of the created token |
| `importMaterial`, `importPassphrase` | Encrypted sample key pair to import, and its password. The key was made for this collection only |
| `exportPassphrase` | Password that protects the exported key |
| `tokenName`, `keyAlias`, `keyCreationId`, `keyImportId`, `keyReference` | Set by the first request of folder 2, new for every run |

The requests save the other variables, such as `createdKeyMeta` and `signatureData`, for the requests after them.

> **Warning:** Use test keys only. The requests carry the activation code and the passwords in plain text.

## 3. Run the requests

Run the folders in order:

1. **Connector:** identity, health, metrics and attribute definitions.
2. **Create and use a key:** creates a token with an RSA key pair, signs and verifies, encrypts and decrypts, and generates random data.
3. **Import and export:** imports `importMaterial` as an exportable key, and exports it.
4. **Clean up:** destroys the created key pair. The imported key stays until you remove the database.

To run everything from the command line, use [newman](https://github.com/postmanlabs/newman):

```sh
npx newman run docs/postman/software-cryptography-provider.postman_collection.json \
  -e docs/postman/software-cryptography-provider.postman_environment.json
```

## 4. Stop the containers

```sh
docker rm -f softcp-connector softcp-db
```

```sh
docker network rm softcp
```
