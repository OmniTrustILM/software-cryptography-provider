---
sidebar_position: 4
---

# Operate the connector

## Back up the database and the encryption key

The keys exist only in the database of the connector. Back up:

- the schema `softcp` in the database
- the encryption key, from the Secret of the connector
- the activation code of each token, in a password manager

With the activation code, the keys in a keystore can be recovered even if the encryption key is lost.

## Keep tokens small

To create a key, the connector reads and rewrites the whole keystore of the token. Each key therefore makes the next one slower to create. SLH-DSA keys slow it down the most. After a few dozen keys, creating one can take longer than ILM Core waits (35 seconds by default). The platform then reports an error, although the connector has stored the key.

A large token can also delay signing and other operations with existing keys. The connector opens the whole keystore for the first operation and then keeps the keys in memory for 60 seconds. Operations in that time are not affected by the size of the token. The next operation after it, or after a change of the keys in the token, opens the keystore again.

Create several tokens instead of one large one.

## Run several replicas

Several replicas can share one database. Set the number of replicas:

- Helm: `replicaCount: 2`
- Kubernetes Operator: `spec.replicas: 2`

The chart creates no autoscaler, so the `autoscaling` limits have no effect. If you run an autoscaler of your own, keep `autoscaling.enabled: true`: the chart then does not set the number of replicas, and `replicaCount` has no effect. Otherwise, remove the `autoscaling` block and set the number with `replicaCount`.

Replicas do not avoid downtime during an [upgrade](#upgrade). An old and a new version must not use the same database at the same time.

## Remove a token

What happens to the keystore depends on the interface version of the `Token`:

| `Token` | When you delete it in the platform |
|---|---|
| Cryptography Provider v2 | The keystore always stays in the database. You can [connect to it again](integration-guide.md#connect-to-an-existing-keystore) |
| Cryptography Provider v1 | The keystore stays, unless `TOKEN_DELETE_ON_REMOVE` is `true` |

Leave `TOKEN_DELETE_ON_REMOVE` at `false` if a v1 and a v2 `Token` use the same keystore. Otherwise, deleting the v1 `Token` also deletes the keys of the other one.

To remove the keys for good, destroy them in the platform before you delete the `Token`.

## Upgrade

An upgrade interrupts the service for a short time, because the old pods stop before the new ones start.

1. Back up the database.
2. Install the new version:
   - With the Kubernetes Operator, change `spec.image.tag` and apply the resource.
   - With Helm, use the values of your installation. Remove `image.tag` and `image.digest` from them first if you did not set them on purpose: otherwise the old image stays in use.

     ```bash
     helm upgrade software-cryptography-provider \
       oci://hub.omnitrustregistry.com/ilm-helm/software-cryptography-provider \
       --version <VERSION> --namespace ilm --values values.yaml --wait
     ```

3. Check the [health of the connector](#monitor-the-connector).

The connector updates its tables when it starts. Keep the encryption key as it is.

A database that a newer version has updated cannot always be used by an older one. To go back, restore the backup. In particular, versions before 1.4.0 cannot read activation codes that version 1.4.0 or later has written.

### Upgrade to 1.6.0

This applies to the Helm chart only:

- `replicaCount` now takes effect. Before, `global.replicaCount` always replaced it. In the platform chart, it still does.
- The `autoscaling` limits have no effect, see [Run several replicas](#run-several-replicas).

### Upgrade from a chart older than 1.4.0

Helm 4 can stop with the message `spec.strategy.rollingUpdate: Forbidden`. The old version then keeps running. Change the strategy of the deployment once, and repeat the upgrade:

```bash
kubectl -n ilm patch deployment software-cryptography-provider-deployment --type=json \
  -p '[{"op":"replace","path":"/spec/strategy","value":{"type":"Recreate"}}]'
```

## Monitor the connector

| Path | Content |
|---|---|
| `/v2/health` | The state of the connector and of its database |
| `/v2/health/liveness`, `/v2/health/readiness` | The probes of Kubernetes. The connector is not ready while its database is unreachable |
| `/v1/metrics` | Metrics for Prometheus |

The connector writes its log as JSON, one object per line. It masks passwords and keys. Each line of a request carries the `correlation_id`, which the platform can send in the header `correlation-id`.
