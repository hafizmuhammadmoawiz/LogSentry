# Incident Summary – LogSentry Sample SSH Logs

## What happened?

The synthetic Linux SSH authentication sample contains a burst of failed password attempts from the same source address. LogSentry identifies six failed attempts associated with `192.0.2.10` within the two-minute detection window. The sample also contains one successful SSH login from `198.51.100.25`, a separate failed attempt from `203.0.113.7`, an invalid-user notice, an unrelated system event, and a deliberately malformed line.

## Timeline

| Time (Dec 19) | Event |
|---|---|
| 10:00:00 | First failed SSH password attempt from `192.0.2.10`. |
| 10:00:15–10:01:15 | Five more failed attempts from the same address; six failures occur within 75 seconds. |
| 10:03:00 | Successful SSH login for the sample account `demo_user` from `198.51.100.25`. |
| 10:04:00 | One failed password attempt from `203.0.113.7`. |
| 10:04:10 | An invalid-user notice is recorded for `203.0.113.7`; this is not counted as a completed login result by the parser. |

## Detection and potential impact

The six failures from `192.0.2.10` exceed the configured rule of five failed attempts within two minutes, so LogSentry raises an IP-based brute-force alert. This pattern may indicate password guessing. The sample does not establish that an account was compromised; the successful login is from a different source address and must be investigated separately if this were a real environment.

All addresses and usernames in the supplied sample are fictional/documentation examples. In particular, `192.0.2.10`, `198.51.100.25`, and `203.0.113.7` are reserved for documentation and are not evidence of real external attackers.

## Recommendations

1. **Account lockout or progressive delays:** Temporarily lock accounts or increase login delays after repeated failures, with a safe recovery process to reduce denial-of-service risk.
2. **Rate limiting:** Limit SSH authentication attempts per source address and apply automated temporary blocks when thresholds are exceeded.
3. **Use SSH keys and disable password authentication where practical:** Require strong key-based authentication and protect private keys with passphrases.
4. **Enable monitoring and alert review:** Forward authentication logs to a central logging/SIEM system and investigate repeated failures and unexpected successful logins.
5. **Restrict SSH exposure:** Allow SSH only from trusted management networks using a firewall or VPN, and keep SSH software updated.

## Conclusion

The sample demonstrates a brute-force-like burst that meets LogSentry's detection threshold. The recommended controls reduce password-guessing opportunities and improve visibility. This is a training exercise based on synthetic logs, not a confirmed real-world incident.
