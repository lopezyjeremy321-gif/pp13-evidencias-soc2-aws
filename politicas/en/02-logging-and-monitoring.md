# Logging and monitoring policy · [COMPANY]

> Template for SOC 2 readiness. Version 0.1 · Owner: [ROLE] · Review: yearly.

**TSC:** CC7.1, CC7.2, CC7.3 · **Technical controls:** `cloudtrail_multirregion`, `cloudtrail_validacion_archivos`, `guardduty_activo`, `config_grabando`, `securityhub_activo`

## 1. Purpose
Detect anomalous activity and configuration changes early, and keep intact logs to investigate them.

## 2. Rules
1. CloudTrail logs every region, with log file validation, to a dedicated private, encrypted, versioned bucket.
2. GuardDuty and Security Hub are on in every region in use. AWS Config records configuration changes.
3. Logs are kept for at least [12] months.
4. High and critical alerts are reviewed within [1] business day; the rest weekly. Each review is recorded (date, person, decision).
5. Nobody can turn logging off without an approved change (see the change management policy).

## 3. Evidence
Weekly result of the listed controls; record of reviewed alerts.
