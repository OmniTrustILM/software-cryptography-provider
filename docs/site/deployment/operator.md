---
sidebar_position: 2
sidebar_label: Kubernetes Operator
---

# Deploy with the Kubernetes Operator

The Kubernetes Operator deploys the connector and registers it in the platform. First [prepare the database and the Secret](index.md).

## 1. Create the `Connector` resource

Save this as `software-cryptography-provider.yaml`:

```yaml
apiVersion: otilm.com/v1alpha1
kind: Connector
metadata:
  name: software-cryptography-provider
  namespace: ilm
spec:
  replicas: 1
  strategy:
    type: Recreate
  image:
    repository: hub.omnitrustregistry.com/ilm/software-cryptography-provider
    tag: "<VERSION>"
  service:
    port: 8080
  securityContext:
    runAsNonRoot: true
    readOnlyRootFilesystem: true
  volumes:
    - name: tmp
      mountPath: /tmp
      emptyDir:
        medium: Memory
        sizeLimit: 1Mi
  env:
    - name: JDBC_URL
      value: "jdbc:postgresql://postgres.example.com:5432/softcp?characterEncoding=UTF-8"
  secretRefs:
    - name: software-cryptography-provider-credentials
      type: env
      keys:
        - secretKey: username
          envVar: JDBC_USERNAME
        - secretKey: password
          envVar: JDBC_PASSWORD
        - secretKey: encryption_key
          envVar: ENCRYPTION_KEY
  probes:
    liveness:
      path: /v2/health/liveness
    readiness:
      path: /v2/health/readiness
    startup:
      path: /v2/health/liveness
      failureThreshold: 45
  metrics:
    enabled: true
    path: /v1/metrics
  registration:
    name: "Software-Cryptography-Provider-v2"
    platformUrl: "http://core.ilm.svc.cluster.local:8080/api"
    authType: none
```

Adjust these values:

| Value | What to set |
|---|---|
| `namespace` | The namespace of the platform. See [Network access](#network-access) for another one |
| `<VERSION>` | A [released version](https://github.com/OmniTrustILM/software-cryptography-provider/releases) of the connector |
| `JDBC_URL` | The address and the name of your database |
| `platformUrl` | The API of the platform, with `/api` at the end. The example fits a platform that the operator runs in the namespace `ilm`. For another platform, use its public URL, such as `https://ilm.example.com/api` |

Then apply it:

```bash
kubectl apply -f software-cryptography-provider.yaml
```

## 2. Check the deployment

```bash
kubectl -n ilm get connector software-cryptography-provider
```

Wait until `PHASE` is `Running` and `HEALTHY` is `True`. If the pod does not start, see [Troubleshooting](../troubleshooting.md).

## 3. Approve the connector

In the platform, open the connector `Software-Cryptography-Provider-v2` and approve it if it waits for approval.

Continue with the [integration guide](../integration-guide.md).

## Network access

The connector does not authenticate its callers. The operator creates a NetworkPolicy that admits all pods in the namespace of the connector, and the operator itself. If the platform runs in another namespace, add a NetworkPolicy that admits the pods of ILM Core to port 8080.

If other workloads share the namespace, set `spec.networkPolicy.enabled` to `false` and apply your own policy first. It must admit ILM Core and the operator.

The operator registers the address of the connector inside the cluster. If the platform runs in another cluster, leave out `registration`, and register an address by hand that ILM Core can reach.

## Change or remove the connector

Change the resource and apply it again. The [configuration reference](configuration.md) lists the settings, and [The Connector CR](https://docs.otilm.com/docs/certificate-key/installation-guide/deployment/deployment-operator/custom-resources/connector) describes all fields. The operator restarts the pod when the Secret changes.

When you delete the resource, the database, the Secret and the registration in the platform remain. Remove the registration in the platform by hand.
