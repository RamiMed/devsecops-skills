# DevSecOps

14 DevOps and security skills for Claude Code and Codex: containers, CI/CD, Kubernetes, Terraform, deployments, SLOs, incidents, leaked secrets, vulnerabilities, secure code review, threat modeling, cloud IAM, and a full repository audit that combines them.

Describe what you need and the agent picks the skill, for example "audit this repository and tell me what to fix first". Scripts need Bash and Python 3.9 or later. Scanners such as gitleaks and Trivy are optional and used when installed.

A bundled local MCP server exposes the analysers as 8 tools that change nothing. Run `mcp/server.py` without `--tools-only` to also serve the skills to clients that do not support them.
