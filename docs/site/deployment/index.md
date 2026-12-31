---
sidebar_position: 2
---

# Deployment

The connector is one container with a PostgreSQL database. Prepare the database and one Secret, then deploy with Helm or with the Kubernetes Operator.

## Before you begin

You need:

- the platform in version 2.21.0 or later
- a namespace in Kubernetes; the examples use `ilm`
- a PostgreSQL server, version 12 or later, that the cluster can reach

The image and the chart are public, so you need no registry account.

## 1. Prepare the database

Create a user and a database, or use an existing one. The user must be allowed to create a schema:

```sql
CREATE USER softcp WITH PASSWORD '<DB_PASSWORD>';
CREATE DATABASE softcp OWNER softcp;
```

On its first start, the connector creates the schema `softcp` and its tables.

## 2. Create the Secret

The Secret holds the database credentials and the encryption key:

```bash
kubectl -n ilm create secret generic software-cryptography-provider-credentials \
  --from-literal=username=softcp \
  --from-literal=password='<DB_PASSWORD>' \
  --from-literal=encryption_key="$(openssl rand -base64 32)"
```

The encryption key protects the activation codes of your tokens in the database:

- **Set it before the first start.** Without it, a connector that Helm deployed starts with a default key that is public in its source code, and writes the warning `ENCRYPTION_KEY is not set` to its log.
- **Never change it.** The connector cannot read activation codes that were stored under another key.
- **Back it up** together with the database. To print it:

  ```bash
  kubectl -n ilm get secret software-cryptography-provider-credentials \
    -o jsonpath='{.data.encryption_key}' | base64 -d
  ```

## 3. Deploy the connector

| | [Helm](helm.md) | [Kubernetes Operator](operator.md) |
|---|---|---|
| You write | A values file | A `Connector` resource |
| Registration in the platform | By hand, or automatic if you set it | Automatic |
| Network access | You switch on a NetworkPolicy in the values | The operator creates a NetworkPolicy |
| Requires | Helm 3.8 or later | Kubernetes Operator 1.1.0 or later |

### As part of the platform chart

If you installed the platform with its Helm chart, you can deploy the connector with it. It then uses the database of the platform, and is registered and upgraded together with the platform:

1. [Create the Secret](#2-create-the-secret) as above, with the user and the password of the platform database.
2. Add this to the values of the platform, with the name of your platform release:

   ```yaml
   softwareCryptographyProvider:
     enabled: true
     existingSecret: software-cryptography-provider-credentials
     networkPolicy:
       enabled: true
       ingress:
         - podSelector:
             matchLabels:
               app.kubernetes.io/name: platform-core
         - podSelector:
             matchLabels:
               batch.kubernetes.io/job-name: <PLATFORM_RELEASE>-register-connectors-job
         - podSelector:
             matchLabels:
               app.kubernetes.io/component: test-connection
   ```

   The policy [restricts the network access](helm.md#2-restrict-network-access) to ILM Core, to the job that registers the connectors, and to the pod that `helm test` starts. It needs version 2.22.0 or later of the platform chart. Older versions ignore `networkPolicy`.

3. Upgrade the platform.

If the connector already runs without this Secret, [keep its encryption key](configuration.md#database-credentials-in-the-chart-values).

## Sizing

<!-- ilm:sizing -->

Neither method sets resource requests by default. Set them to these figures if your cluster needs them.
