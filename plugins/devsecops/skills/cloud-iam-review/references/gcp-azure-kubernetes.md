# Google Cloud, Azure and Kubernetes

## Google Cloud

- Permissions are inherited: organisation, folder, project, resource. A role granted on a folder does not appear in the project policy. Check with `gcloud asset analyze-iam-policy` or Policy Analyzer.
- Avoid the basic roles `owner`, `editor` and `viewer`. The default Compute Engine service account may have `editor`, depending on the age and policies of the organisation.
- Escalation: `iam.serviceAccounts.getAccessToken`, `actAs`, `iam.serviceAccountKeys.create`, `setIamPolicy`, `cloudbuild.builds.create`, `deploymentmanager.deployments.create`.
- `roles/iam.serviceAccountTokenCreator` or `serviceAccountUser` granted on the project applies to all its service accounts. Grant it on one account.
- `allUsers` and `allAuthenticatedUsers` are both public: the second means any Google account.
- Workload identity federation: the provider needs an `attribute-condition` limiting the GitHub owner, and the binding must target one repository.

```bash
gcloud projects get-iam-policy PROJECT --format=json
gcloud iam service-accounts keys list --iam-account=ACCOUNT --managed-by=user
```

## Azure

- Two separate systems: Azure RBAC (resources) and Entra ID roles (directory). Review both.
- `Owner`, `User Access Administrator` and `Role Based Access Control Administrator` can grant themselves the rest. `Contributor` cannot assign roles, but can run code on machines that have a managed identity.
- Entra escalation: owner of an application, `Application Administrator`, and the Graph permissions `RoleManagement.ReadWrite.Directory` and `AppRoleAssignment.ReadWrite.All`.
- Assign at the level of the resource group or resource, not the subscription. Use PIM for temporary administrator rights.
- Federated credentials: exact `subject`, for example `repo:OWNER/REPO:environment:production`.
- Shared keys of storage accounts and long SAS links bypass RBAC.

```bash
az role assignment list --all --include-inherited -o table
```

## Kubernetes RBAC

- Rights only add up, there is no deny. Look at all bindings of a subject.
- Equivalent to administrator, or close: `*` verbs, `escalate`, `bind`, `impersonate`, creation of pods in a privileged namespace, `nodes/proxy`, `serviceaccounts/token`, editing admission webhooks.
- `list` or `watch` on `secrets` returns their contents, like `get`.
- `system:authenticated` can include a very large population on some managed clusters. `system:masters` cannot be restricted by RBAC.
- A cloud identity attached to a service account (IRSA, EKS Pod Identity, Workload Identity) is available to any pod that uses this account.

```bash
kubectl auth can-i --list --as=system:serviceaccount:NAMESPACE:NAME -n NAMESPACE
kubectl get clusterrolebindings -o wide
```
