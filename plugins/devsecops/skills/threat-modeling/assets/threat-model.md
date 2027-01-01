# Threat model: <system>

Scope, date, and the version or commit reviewed.

## Data flow

```mermaid
flowchart LR
  user([User]) -->|HTTPS| api
  subgraph trusted [Private network]
    api[API] --> db[(Database)]
  end
```

## Assets

| Asset | Why an attacker wants it | Sensitivity |
|---|---|---|

## Trust boundaries

| Boundary | What crosses it | How the caller is authenticated and authorised |
|---|---|---|

## Threats

| ID | Boundary or component | Scenario (who does what, to get what) | STRIDE | Likelihood | Impact | Existing control (file or setting) | Decision |
|---|---|---|---|---|---|---|---|
| T1 | | | | | | | fix / accept / transfer |

## Actions

| Threat | Change | Owner | How it is verified |
|---|---|---|---|

## Assumptions and open questions
