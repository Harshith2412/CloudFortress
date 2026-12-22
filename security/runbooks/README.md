# Runbook index

| id | title | trigger events | default severity | containment workflows |
|---|---|---|---|---|
| [RB-01-compromised-user](RB-01-compromised-user.md) | Compromised user account | login_anomaly | high | revoke-identity-sessions |
| [RB-02-excessive-privilege](RB-02-excessive-privilege.md) | Excessive privilege / privilege drift | privilege_change | high | remove-privileged-membership |
| [RB-03-unauthorized-vpn-peer](RB-03-unauthorized-vpn-peer.md) | Unauthorized or expired VPN peer | vpn_peer_unauthorized | high | remove-expired-vpn-peer |
| [RB-04-suspicious-network-event](RB-04-suspicious-network-event.md) | Suspicious network event | ids_alert | medium | restore-firewall-policy, quarantine-endpoint |
| [RB-05-endpoint-visibility-loss](RB-05-endpoint-visibility-loss.md) | Endpoint loss of visibility | agent_heartbeat_missing | high | restore-monitoring-agent, quarantine-endpoint |
| [RB-06-high-risk-vulnerability](RB-06-high-risk-vulnerability.md) | High-risk vulnerability | high_risk_vuln | high | open-vuln-ticket, remediate-outdated-package |
| [RB-07-misconfiguration-drift](RB-07-misconfiguration-drift.md) | Misconfiguration drift / failed change | config_drift | medium | restore-app-config, restore-firewall-policy, restore-file-permissions |
| [RB-08-certificate-expiry](RB-08-certificate-expiry.md) | Certificate expiry | cert_expiry | medium | renew-certificate |
| [RB-09-secret-exposure](RB-09-secret-exposure.md) | Suspected secret exposure | secret_exposure | critical | rotate-service-secret, revoke-identity-sessions |
| [RB-10-backup-restore-failure](RB-10-backup-restore-failure.md) | Failed backup or restore | backup_failed | high | restore-dataset-from-backup |
