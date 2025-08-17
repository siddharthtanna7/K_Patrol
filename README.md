# KPatrol

Kubernetes RBAC permission scanner

## Build

```bash
go build -o kpatrol main.go
```

## Run

```bash
# Make sure kubectl is configured to your cluster
./kpatrol config.yaml
```

## Config

Create a yaml file with permissions you want to scan for:

```yaml
sensitivePermissions:
  - name: "Secrets Access"
    resources: ["secrets"]
    verbs: ["get", "list"]
    impact: "Can read secrets"
    apiGroups: [""]
    exceptions:
      users: ["system:admin"]
```

Check `sample/config.yaml` for more examples.