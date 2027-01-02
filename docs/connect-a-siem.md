# Connect a SIEM

Your SIEM finds the incident. Corvin takes over at the next question: must it
be reported, to whom, by when, and can you show it later. So the SIEM sends
Corvin only the alerts a person already treats as an incident, and keeps
everything else.

Four steps: give the SIEM a secret or a key, test the connection, tell the
SIEM which alerts to send, and say which facts it already knows.

## 1. Give it a secret, or a key

Each sending system has its own. Make a secret for everything that can run a
script, such as Splunk or Wazuh:

```bash
python3 -c 'import base64, secrets; print("whsec_" + base64.b64encode(secrets.token_bytes(32)).decode())'
```

Add it on the Corvin server, under the name you want to see on incidents, and
restart Corvin:

```bash
WEBHOOK_SOURCES='{"splunk": {"secrets": ["whsec_..."], "rate_limit_per_minute": 30}}'
```

Elastic and Microsoft Sentinel can't run a script, but they can send a key:

```bash
python3 -c 'import secrets; print("whkey_" + secrets.token_urlsafe(32))'
```
```bash
WEBHOOK_SOURCES='{"elastic": {"api_keys": ["whkey_..."], "rate_limit_per_minute": 30}}'
```

**A secret is the safer of the two.** It never leaves the sending system: it
signs each alert, so nobody can change one on the way or send it again later. A
key is sent along with every alert, so whoever gets hold of it can send alerts
under that name. Use a key only for a system that can't sign, and only over
https. Corvin's **Audit** page marks the calls that came with one.

To replace either, list the new one next to the old, change the sending
system, then take the old one out.

## 2. Test the connection

Elastic and Sentinel have their own test, in step 3. For the others, copy one
file, [`scripts/send_to_corvin.py`](../scripts/send_to_corvin.py), to the
machine the alerts come from. It needs Python 3.8 or later and nothing else. Keep the secret in a file only that system's account can read.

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

### Elastic

Elastic sends the alert itself, with its key. Its webhook connector needs a
Gold licence or higher.

1. In Kibana, create a **Webhook** connector: method `POST`, URL
   `https://corvin.example.com/webhook/incidents`, authentication **Basic**,
   user name `elastic` and the key as the password. The user name is the name
   you gave it in `WEBHOOK_SOURCES`. If you use `xpack.actions.allowedHosts`,
   add Corvin's host to it.
2. Try it on the connector's **Test** tab with this body:
   `{"schema_version": 1, "title": "Connection test", "test": true}`. It is
   listed on Corvin's **Audit** page and opens no incident.
3. Add the connector as an action to each rule that finds incidents, with the
   action frequency **For each alert** and this body:

```json
{
  "schema_version": 1,
  "title": "{{rule.name}}",
  "description": "Elastic rule: {{rule.url}}",
  "source_reference": "{{alert.uuid}}"
}
```

Add a fact only to a rule that proves it every time it fires:
`"facts": {"malicious_unauthorised_access": true}`.

### Microsoft Sentinel

Sentinel sends the incident itself, with its key, through a playbook. A
playbook is an Azure Logic App, which Microsoft bills by use.

1. Create a playbook with the **Microsoft Sentinel incident** trigger.
2. Give it a parameter `corvinKey` of type `securestring` that holds the key
   ([how Microsoft describes it](https://learn.microsoft.com/azure/logic-apps/set-up-security-permissions)),
   so that nobody reads it in the playbook.
3. Add an **HTTP** action. In code view it looks like this; the user name is
   the name you gave it in `WEBHOOK_SOURCES`:

```json
{
  "type": "Http",
  "inputs": {
    "method": "POST",
    "uri": "https://corvin.example.com/webhook/incidents",
    "authentication": {
      "type": "Basic",
      "username": "sentinel",
      "password": "@parameters('corvinKey')"
    },
    "body": {
      "schema_version": 1,
      "title": "@take(triggerBody()?['object']?['properties']?['title'], 300)",
      "description": "Sentinel incident: @{triggerBody()?['object']?['properties']?['incidentUrl']}",
      "source_reference": "@{triggerBody()?['object']?['properties']?['incidentNumber']}",
      "detected_at": "@triggerBody()?['object']?['properties']?['createdTimeUtc']"
    }
  }
}
```

4. Try it: add `"test": true` to the body, run the playbook on any incident
   and look at Corvin's **Audit** page. Then take the line out again.
5. Add an automation rule that runs the playbook when an incident is created,
   with conditions for the ones a person would treat as an incident.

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

Elastic and Sentinel try again by their own rules. A playbook's HTTP action
makes up to 4 more tries within a few minutes; its retry policy can be set to
more, so that an alert outlasts a longer outage.

## What was tested

The script runs in Corvin's own tests against the real webhook, called the way
Splunk and Wazuh call it, and it was tried on Python 3.8, 3.9 and 3.13. The
steps above follow the vendors' documentation as read on 22 December 2026,
apart from three Splunk details that were not found there and come from
general knowledge of it: what `default.meta` does, `action.send_to_corvin = 1`
in `savedsearches.conf`, and the settings arriving under `configuration` in
what Splunk hands the script.

For Elastic and Sentinel, Corvin's own tests fill in the two examples above and
send them to the real webhook. The steps follow the documentation as read on
2 January 2027; the licence Elastic asks for is from its source code, and the
names of a Sentinel incident's fields from Microsoft's own published playbooks.

None of this has been run inside a real Splunk, Wazuh, Elastic or Sentinel yet,
so try it in a test setup first.
