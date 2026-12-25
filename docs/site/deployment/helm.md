---
sidebar_position: 1
sidebar_label: Helm
---

# Deploy with Helm

First [prepare the database and the Secret](index.md).

## 1. Write the values

Save this as `values.yaml`, with the address of your database:

```yaml
existingSecret: software-cryptography-provider-credentials
database:
  host: postgres.example.com
  port: 5432
  name: softcp
global:
  database:
    pgBouncer:
      enabled: false    # connect to the database directly
```

By default, the chart connects through the PgBouncer of the platform, at `pg-bouncer-service:5432`. Turn it off as shown when you use your own database.

## 2. Restrict network access

The connector does not authenticate its callers, and the chart creates no NetworkPolicy. Admit only ILM Core before you install it. The network plugin of the cluster must enforce NetworkPolicies. This example fits a platform that its Helm chart installed in the same namespace:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: software-cryptography-provider
  namespace: ilm
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: software-cryptography-provider
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: platform-core
      ports:
        - port: 8080
```

If Prometheus reads the metrics of the connector, add a second entry under `from` that admits its pods.

Check the labels of your Core pods:

```bash
kubectl -n ilm get pods --show-labels
```

Then save the policy as `networkpolicy.yaml` and apply it:

```bash
kubectl apply -f networkpolicy.yaml
```

## 3. Install the chart

Replace `<VERSION>` with a [released version](https://github.com/OmniTrustILM/software-cryptography-provider/releases) of the connector:

```bash
helm install software-cryptography-provider \
  oci://hub.omnitrustregistry.com/ilm-helm/software-cryptography-provider \
  --version <VERSION> --namespace ilm --values values.yaml --wait
```

## 4. Check the deployment

Forward the port in one terminal:

```bash
kubectl -n ilm port-forward service/software-cryptography-provider-service 8080:8080
```

And read the health in another:

```bash
curl -s http://localhost:8080/v2/health
```

The status of the connector and of its database must be `UP`. If the pod does not start, see [Troubleshooting](../troubleshooting.md).

## 5. Register the connector

In the platform, add a connector:

| Field | Value |
|---|---|
| Name | For example `Software-Cryptography-Provider-v2` |
| Version | v2 |
| URL | `http://software-cryptography-provider-service.ilm.svc.cluster.local:8080` |
| Authentication type | None |

Continue with the [integration guide](../integration-guide.md).

## Change other values

The [configuration reference](configuration.md) lists the settings of the connector. All values of the chart, with their descriptions:

```bash
helm show values oci://hub.omnitrustregistry.com/ilm-helm/software-cryptography-provider --version <VERSION>
```

Apply a change with `helm upgrade` and the same options as in step 3. After you change the Secret, restart the pod yourself:

```bash
kubectl -n ilm rollout restart deployment software-cryptography-provider-deployment
```
