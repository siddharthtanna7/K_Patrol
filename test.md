| Rule ID | Rule Name                | Description                                                                 | Status |
|---------|--------------------------|-----------------------------------------------------------------------------|--------|
| ATM-003 | Argo CD RBAC             | Initial admin password is stored as Kubernetes secret.                       | High   |
| ATM-004 | Argo CD RBAC             | UI local users' credentials never expire, and without strong authentication. | High   |
| ATM-006 | Argo CD Secrets Management | Never-expiring tenant cluster credentials are stored as Kubernetes secrets.   | High   |
| ATM-011 | CD Workflow              | Default project is unrestricted.                                             | High   |
| ATM-018 | Kubernetes RBAC          | Service Account has cluster-admin permissions on the Operations cluster.      | High   |
| ATM-019 | Kubernetes RBAC          | ClusterRole and ClusterRoleBinding on tenant cluster grant cluster-admin permissions. | High   |
| ATM-001 | Argo CD Availability     | Control plane is deployed in a non high-availability mode.                    | Medium |
| ATM-002 | Argo CD Availability     | Unrestricted or insufficient policies for write access to source repository.  | Medium |
| ATM-005 | Argo CD RBAC             | Insufficient command and control over ApplicationSet RBAC.                   | Medium |
| ATM-007 | Argo CD Secrets Management | Private code repository credentials are stored as Kubernetes Secrets.         | Medium |
| ATM-008 | CD Workflow              | GPG signature verification of Git commits is not enforced.                   | Medium |
| ATM-010 | CD Workflow              | Limited capability to manage and validate auto-sync.                         | Medium |
| ATM-013 | Detection & Logging      | Lack of visibility into Argo CD access control.                              | Medium |
| ATM-014 | Data Security            | Redis is not password-protected by default.                                  | Medium |
| ATM-015 | Data Security            | Redis communications are not encrypted by default.                           | Medium |
| ATM-016 | Data Security            | Gitea webhook secret(s) are not automatically validated.                     | Medium |
| ATM-017 | Kubernetes Networking    | Lack of network segregation for the Argo CD resources.                       | Medium |
| ATM-009 | CD Workflow              | Trusted GPG keys stored in a ConfigMap in the argocd namespace.              | Low    |
| ATM-012 | Detection & Logging      | Lack of visibility into Argo CD application-level activity.                  | Low    |
