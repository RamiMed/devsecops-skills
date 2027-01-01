# DevSecOps Skills

14 skills DevOps et sécurité pour **Claude Code** et **Codex**. Un seul jeu de fichiers `SKILL.md` sert aux deux agents.

Les skills sont rédigés en anglais, mais se déclenchent aussi sur des demandes en français, et l'agent répond dans votre langue.

## Installation

### Par script

```bash
git clone https://github.com/RamiMed/devsecops-skills.git
cd devsecops-skills
./install.sh
```

| Option | Effet |
|---|---|
| `--target claude` ou `codex` | Un seul agent (par défaut : les deux) |
| `--project DIR` | Installe dans un dépôt, à commiter pour toute l'équipe |
| `--only a,b` | Seulement ces skills |
| `--link` | Liens symboliques, pour suivre les mises à jour |
| `--dry-run`, `--list`, `--uninstall` | Simuler, lister, retirer |

| | Claude Code | Codex |
|---|---|---|
| Compte utilisateur | `~/.claude/skills` | `~/.agents/skills` |
| Dépôt | `.claude/skills` | `.agents/skills` |

Un skill du même nom que le script n'a pas installé n'est jamais modifié. Ouvrez une nouvelle session après l'installation.

### Comme plugin

Directement depuis GitHub :

```bash
claude plugin marketplace add RamiMed/devsecops-skills
claude plugin install devsecops@devsecops-skills
```

```bash
codex plugin marketplace add RamiMed/devsecops-skills
codex plugin add devsecops@devsecops-skills
```

Choisissez le script **ou** le plugin : les deux ensemble chargeraient chaque skill deux fois.

## Utilisation

Décrivez simplement le besoin, l'agent choisit le skill. Pour en imposer un :

| | Script | Plugin |
|---|---|---|
| Claude Code | `/devsecops-audit` | `/devsecops:devsecops-audit` |
| Codex | `$devsecops-audit` | `$devsecops:devsecops-audit` |

Pour commencer : « audite ce dépôt et dis-moi quoi corriger en premier ».

## Les skills

| Skill | Usage | Inclus |
|---|---|---|
| `devsecops-audit` | Audit complet, s'appuie sur tous les autres | Inventaire, modèle de rapport |
| **DevOps** | | |
| `container-hardening` | Dockerfile, images, compose | Modèles Node, Python, Go |
| `cicd-pipelines` | GitHub Actions, GitLab CI | Auditeur de workflows, 3 pipelines |
| `kubernetes-manifests` | Manifestes, Helm, RBAC, réseau | Déploiement durci, NetworkPolicy |
| `kubernetes-troubleshooting` | Pods en erreur, 502, DNS | Collecte en lecture seule |
| `terraform-review` | « Ce plan est-il sûr ? » | Analyse des changements risqués |
| `safe-deployments` | Canary, rollback, migrations SQL | Guide PostgreSQL et MySQL |
| `observability-slo` | SLO, alertes, métriques | Générateur de règles Prometheus |
| `incident-response` | Panne, intrusion, postmortem | Procédure intrusion, modèle |
| **Sécurité** | | |
| `secrets-leaks` | Clé exposée, rotation | Scan gitleaks masqué, guide de rotation |
| `vulnerability-triage` | CVE, dépendances | Fusion Trivy, Grype, npm ; tri KEV et EPSS |
| `secure-code-review` | Failles applicatives | Points de contrôle par thème |
| `threat-modeling` | Menaces avant de construire | Modèle STRIDE |
| `cloud-iam-review` | AWS, GCP, Azure, RBAC | Auditeur de policies AWS |

## MCP

Le package fonctionne avec MCP dans les deux sens.

**Les skills utilisent vos serveurs MCP.** Si GitHub, Datadog, Grafana, Kubernetes, Terraform ou Slack sont connectés, chaque skill indique à l'agent ce qu'il peut y chercher. Sans eux, il utilise la ligne de commande.

**Le package est aussi un serveur MCP.** Il démarre tout seul avec le plugin et fournit 8 outils qui ne modifient rien :

| Outil | Rôle |
|---|---|
| `detect_stack` | Inventaire d'un dépôt |
| `audit_workflows` | Failles des workflows GitHub Actions |
| `scan_secrets` | Secrets exposés, sans jamais renvoyer leur valeur (nécessite `gitleaks`) |
| `review_terraform_plan` | Changements risqués d'un plan |
| `audit_iam_policy` | Policies AWS trop larges |
| `triage_vulnerabilities` | Priorités parmi les CVE |
| `slo_burn_rates` | Budget d'erreur et règles Prometheus |
| `kubernetes_diagnostics` | État et journaux d'un namespace, via votre `kubectl` |

Si vous avez installé les skills par script, ajoutez le serveur depuis ce dossier :

```bash
claude mcp add --scope user devsecops -- python3 "$PWD/plugins/devsecops/mcp/server.py" --tools-only
```

```bash
codex mcp add devsecops -- python3 "$PWD/plugins/devsecops/mcp/server.py" --tools-only
```

Pour un client qui ne connaît pas les skills (Claude Desktop, Cursor, etc.), ne mettez pas `--tools-only` : les 14 skills sont alors fournis comme prompts, comme ressources et par l'outil `read_skill`.

```json
{
  "mcpServers": {
    "devsecops": {
      "command": "python3",
      "args": ["/CHEMIN/devsecops-skills/plugins/devsecops/mcp/server.py", "--allow-dir", "/CHEMIN/projets"]
    }
  }
}
```

`--allow-dir` limite les fichiers accessibles à ce dossier. Sans cette option, le serveur lit tout ce que votre compte peut lire. Le serveur est local (stdio) et n'ouvre aucun port. Il gère le protocole 2026-07-28 et les versions précédentes.

## Prérequis

Python 3.9 ou plus récent, et Bash. Les scripts Python n'ont aucune dépendance et n'utilisent pas le réseau.

Facultatifs, utilisés s'ils sont présents : `gitleaks` (8.19 ou plus, nécessaire au scan de secrets), `trivy`, `grype`, `semgrep`, `hadolint`, `actionlint`, `zizmor`, `kubeconform`, `checkov`, `tflint`. Un outil absent est signalé dans la couverture de l'audit.

## Sécurité

- Les audits sont en lecture seule, et les skills demandent à l'agent d'obtenir votre accord avant toute modification en production, des droits ou de l'historique Git.
- Ces consignes guident l'agent mais ne le contraignent pas. La vraie barrière reste la configuration des permissions de Claude Code ou de Codex, et des identifiants aux droits limités.
- Une analyse sans résultat ne prouve pas l'absence de faille.

## Développement

```bash
python3 -m unittest discover -s tests
```

La version est à modifier dans les deux fichiers `plugin.json`. Pour ajouter un skill, créez `plugins/devsecops/skills/<nom>/` avec `SKILL.md` et `agents/openai.yaml`. Les tests vérifient la cohérence de l'ensemble.

Licence MIT.
