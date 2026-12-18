# <a name="Alerting"></a>Alerting

* [Alerting](#Alerting)
    - [Email Sender Accounts](#AlertingEmail)
    - [Event Logging Loopback API](api-event-logging.md)

Malcolm uses the Alerting plugins for [OpenSearch](https://github.com/opensearch-project/alerting) and [OpenSearch Dashboards](https://github.com/opensearch-project/alerting-dashboards-plugin).

See the OpenSearch documentation for usage instructions:

* [Alerting](https://opensearch.org/docs/latest/monitoring-plugins/alerting/index/)
    * [Monitors](https://docs.opensearch.org/latest/observing-your-data/alerting/monitors/)
    * [Triggers](https://docs.opensearch.org/latest/observing-your-data/alerting/triggers/)
    * [Actions](https://docs.opensearch.org/latest/observing-your-data/alerting/actions/)
    * [Notifications](https://docs.opensearch.org/latest/observing-your-data/notifications/index/)

A fresh installation of Malcolm configures an example [custom webhook destination](https://opensearch.org/docs/latest/monitoring-plugins/alerting/monitors/#create-destinations) named **Malcolm API Loopback Webhook** that directs the triggered alerts back into the [Malcolm API](api-event-logging.md) to be reindexed as a session record with `event.dataset` set to `alerting`. The corresponding monitor **Malcolm API Loopback Monitor** is disabled by default, as users will likely want to configure the trigger condition and action to suit individual needs. These examples are provided to illustrate how triggers and monitors can interact with a custom webhook to process alerts.

## <a name="AlertingEmail"></a>Email Sender Accounts

When using an email account to send alerts, users must [authenticate each sender account](https://opensearch.org/docs/latest/monitoring-plugins/alerting/monitors/#authenticate-sender-account) before sending an email. The **Email Alert Sender** group of Malcolm's [authentication settings](authsetup.md#AuthSetup) (in `./scripts/configure` or `./scripts/auth_setup`) securely stores the email account credentials:

* **Email Sender Name** - the name of the sender account as it's referred to in OpenSearch Dashboards' alerting plugin (e.g., `example`)
* **Email Account Username** and **Email Account Password** - the credentials for the email account (e.g., `analyst@example.org`)

When the configuration is saved, these are stored in the OpenSearch keystore (`opensearch/opensearch.keystore`) as `plugins.alerting.destination.email.<sender name>.username` and `plugins.alerting.destination.email.<sender name>.password`. They aren't shown or exported again; to change them, enter them again. Storing them requires Malcolm's OpenSearch container image to be on the host, and since OpenSearch reads its keystore when it starts, Malcolm must be [restarted](running.md#StopAndRestart) if it was running.