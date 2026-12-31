# Connect a SIEM

Your SIEM finds the incident. Corvin takes over at the next question: must it
be reported, to whom, by when, and can you show it later. So the SIEM sends
Corvin only the alerts a person already treats as an incident, and keeps
everything else.

Four steps: give the SIEM a secret, test the connection, tell the SIEM which
alerts to send, and say which facts it already knows.

## 1. Give it a secret

Each sending system has its own. Make one:

```bash
python3 -c 'import base64, secrets; print("whsec_" + base64.b64encode(secrets.token_bytes(32)).decode())'
```

Add it on the Corvin server, under the name you want to see on incidents, and
restart Corvin:

```bash
WEBHOOK_SOURCES='{"splunk": {"secrets": ["whsec_..."], "rate_limit_per_minute": 30}}'
```

## 2. Test the connection

Copy one file, [`scripts/send_to_corvin.py`](../scripts/send_to_corvin.py), to
the machine the alerts come from. It needs Python 3.8 or later and nothing
else. Keep the secret in a file only that system's account can read.

```bash
python3 send_to_corvin.py --test --url https://corvin.example.com --secret-file /etc/corvin.secret
```

> It works. Corvin knows this sender as splunk. No incident was opened.

The test is listed on Corvin's **Audit** page under *Webhook calls*. If it
fails, the message says why.

## 3. Send the alerts

### Splunk

Splunk's own webhook action sends a fixed format it can't sign, so Splunk runs
the script instead, as a custom alert action. Make an app with four files:

```
$SPLUNK_HOME/etc/apps/corvin/
  bin/send_to_corvin.py
  default/app.conf
  default/alert_actions.conf
  metadata/default.meta
```

`app.conf`:

```ini
[ui]
is_visible = 0
label = Corvin

[launcher]
version = 1.0.0
```

`alert_actions.conf`:

```ini
[send_to_corvin]
is_custom = 1
label = Send to Corvin
description = Opens an incident in Corvin
payload_format = json
param.url = https://corvin.example.com
param.secret = file:/opt/splunk/etc/corvin.secret
```

`default.meta`, so that alerts of other apps can use it:

```ini
[]
access = read : [ * ], write : [ admin ]
export = system
```

Restart Splunk. To turn the action on for an alert, add this to the alert's
stanza in `savedsearches.conf`:

```ini
action.send_to_corvin = 1
```

Fields named `corvin_...` in the search result are for Corvin:

```
... | eval corvin_personal_data_involved="true", corvin_reference=host.":".signature
```

`corvin_reference` decides what counts as the same incident: while that
incident is open, the same value again adds no second one; after it is closed,
it opens a new one that names the old one. Without it, every firing of the alert is its own
incident. `corvin_title` replaces the alert's name.

### Wazuh

Copy the script to `/var/ossec/integrations/custom-corvin` and give it the
rights Wazuh asks for:

```bash
chmod 750 /var/ossec/integrations/custom-corvin
chown root:wazuh /var/ossec/integrations/custom-corvin
```

Then, in `/var/ossec/etc/ossec.conf`, choose which alerts to send with
`level`, `rule_id` or `group`, and restart the manager:

```xml
<integration>
  <name>custom-corvin</name>
  <hook_url>https://corvin.example.com</hook_url>
  <api_key>file:/var/ossec/etc/corvin.secret</api_key>
  <level>12</level>
  <alert_format>json</alert_format>
</integration>
```

A rule's group named `corvin_...` states a fact that is true whenever that
rule fires: `<group>corvin_malicious_unauthorised_access,</group>`.

### Anything that can run a command

QRadar, a SOAR playbook, a ticketing system, a cron job:

```bash
export CORVIN_URL=https://corvin.example.com
python3 send_to_corvin.py --secret-file /etc/corvin.secret \
    --title "Ransomware on a file server" --reference case-42 \
    --detected-at 2026-03-10T08:00:00Z \
    --fact critical_services_affected=true --fact downtime_minutes=45
```

It ends with exit code 0 when Corvin has the alert and prints the incident's
address, so the ticket can link to it. Anything else is 1, with the reason.

### Elastic and Microsoft Sentinel

Elastic's webhook connector can send Corvin's format, but it has no way to
sign it, and Corvin accepts only signed calls. Run the script from something
that can start a command when the alert fires: your SOAR, or for Sentinel an
Azure Function called by a playbook. Or sign the call in your own code: the
[webhook contract](webhook-contract.md) has the format.

## 4. Say what the SIEM already knows

Every fact it sends is one a person doesn't have to look up under time
pressure. Send only what the alert proves. What is left out shows as missing
in Corvin and a person answers it; a guess would end up in a report.

| Fact | Send it when |
|---|---|
| `malicious_unauthorised_access` | someone got into your systems, not only tried, even if no data loss is known. Not for a customer fooled by phishing in their own email while your services were unaffected |
| `critical_services_affected` | the system is on your list of critical ones |
| `personal_data_involved` | the system holds personal data |
| `data_subjects_affected_count` | the alert counts the records |
| `data_loss_confidentiality`, `data_loss_integrity`, `data_loss_availability` | data was read, changed or lost |
| `downtime_minutes` | the service is back and you know how long it was down |

The full list is in [`app/schemas/facts.py`](../app/schemas/facts.py). A name
Corvin doesn't have decides nothing, and the script says so.

## What is sent, and what isn't

A title, the alert's ID, when it was detected, the host or agent, a link back
to the alert and the facts. The log lines stay in the SIEM: Corvin does not
need them, and they often hold personal data.

If Corvin is out of reach, the script tries three times within about a minute
and then reports the failure to the SIEM's log. It doesn't keep the
alert for later, so watch for that message.

## What was tested

The script runs in Corvin's own tests against the real webhook, called the way
Splunk and Wazuh call it, and it was tried on Python 3.8, 3.9 and 3.13. The
steps above follow the vendors' documentation as read on 22 December 2026,
apart from three Splunk details that were not found there and come from
general knowledge of it: what `default.meta` does, `action.send_to_corvin = 1`
in `savedsearches.conf`, and the settings arriving under `configuration` in
what Splunk hands the script.

They have not been run inside a real Splunk or Wazuh yet, so try them in a
test setup first.
