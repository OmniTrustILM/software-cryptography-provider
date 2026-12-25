# Deploying software-cryptography-provider with the ILM operator

`software-cryptography-provider.connector.yaml` is a `Connector` resource for a cluster where the ILM operator runs. From it the operator renders a Deployment, a Service, a ServiceAccount and a NetworkPolicy, and registers the v2 interfaces of the connector with ILM Core. Use it instead of the Helm chart in [`deploy/charts/software-cryptography-provider`](../charts/software-cryptography-provider), not together with it.

## Prerequisites

- The ILM operator 1.1.0 or later and its `Connector` CRD.
- A PostgreSQL database, and a user that may create a schema in it.
- The Secret `software-cryptography-provider-credentials` in the namespace of the connector, with the keys `username`, `password` and `encryption_key`. [Prepare the deployment](../../docs/site/deployment/index.md#2-create-the-secret) shows how to create it.

## Apply the manifest

1. Replace the placeholders:

   | Placeholder | Value |
   |---|---|
   | `<NAMESPACE>` | Namespace of the connector, for example `ilm` |
   | `<IMAGE_TAG>` | Released version of the connector |
   | `<JDBC_URL>` | JDBC URL of the database, for example `jdbc:postgresql://postgres.ilm.svc:5432/softcp?characterEncoding=UTF-8` |
   | `<ILM_CORE_API_URL>` | Base API URL of the platform with `/api` at the end, for example `http://core.ilm.svc.cluster.local:8080/api` |

2. Apply it, and wait until the phase is `Running`:

   ```bash
   kubectl apply -f software-cryptography-provider.connector.yaml
   kubectl -n <NAMESPACE> get connector software-cryptography-provider
   ```

[Deploy with the Kubernetes Operator](../../docs/site/deployment/operator.md) describes the next steps, the NetworkPolicy, and what remains when the resource is deleted.
