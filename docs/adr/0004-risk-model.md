# ADR 0004-risk-model: Risk model

Status: accepted (2026-12-22)

## Context
Prioritization must be explainable and must not invent exploitability data.

## Decision
RISK-1.0 multiplicative model (base × criticality × exposure + exploit bonus), components stored per assessment with policy version; missing CVSS/EPSS/KEV stay null and lower confidence.

## Consequences
Transparent and auditable; deliberately simple and not calibrated against real incident data.
