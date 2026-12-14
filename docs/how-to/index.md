---
myst:
  html_meta:
    description: "How-to guides for Charmed MongoDB on VMs and Kubernetes, covering deployment, scaling, authentication, backups, observability, and data migration."
---

(how-to)=
# How-to guides

Key processes and common tasks for deploying, configuring, and operating Charmed MongoDB.

## Deployment and setup

Available deployment methods and operations to consider at deploy-time:

```{toctree}
:titlesonly:
:maxdepth: 2

Deploy <deploy/index>
Configure Juju spaces <configure-juju-spaces>
Manage persistent storage <manage-persistent-storage>
```

## Operations and maintenance

Essential operations to configure and manage a MongoDB cluster:

```{toctree}
:titlesonly:

Scale replicas and shards <scale-replicas-and-shards>
Enable cluster-wide rolling operations <enable-cluster-rolling-ops>
Manage TLS encryption <tls/index>
```

Connect to an application and manage user credentials and authentication:

```{toctree}
:titlesonly:

Manage client connections <manage-client-connections>
Manage passwords <manage-passwords>
Create MongoDB roles <create-roles>
Enable LDAP <enable-ldap>
Enable OIDC <enable-oidc>
```

### Back up and restore

Configure storage providers and manage backups for safety and data migration:

```{toctree}
:titlesonly:
:maxdepth: 2

Back up and restore <back-up-and-restore/index>
```

### Monitoring

Integrate with observability services like Grafana through the Canonical Observability Stack (COS):

```{toctree}
:titlesonly:
:maxdepth: 2

Monitoring <monitoring/index>
```

### Upgrade

Upgrade your MongoDB applications to a new minor revision in-place, or across major versions:

```{toctree}
:titlesonly:
:maxdepth: 3

Upgrade <upgrade/index>
Encryption at rest <encryption-at-rest>
```
## Delete your deployment

Securely decomission your deployment to avoid exposing sensitive data:

```{toctree}
:titlesonly:

Decommission your deployment <decommission>
```

For more information about security hardening, see {ref}`security`.
