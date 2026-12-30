# <a name="OpenSearchInstance"></a>OpenSearch and Elasticsearch instances

* [OpenSearch and Elasticsearch instances](#OpenSearchInstance)
    - [Authentication and authorization for remote data store clusters](#OpenSearchAuth)

Malcolm's default standalone configuration is to use a local [OpenSearch](https://opensearch.org/) instance in a container to index and search network traffic metadata. OpenSearch can also run as a [cluster](https://opensearch.org/docs/latest/opensearch/cluster/) with instances distributed across multiple nodes with dedicated [roles](https://opensearch.org/docs/latest/opensearch/cluster/#nodes) such as cluster manager, data node, ingest node, etc.

As the permutations of OpenSearch cluster configurations are numerous, it is beyond Malcolm's scope to set up multi-node clusters. However, Malcolm can be configured to use a remote OpenSearch cluster rather than its own internal instance.

As an alternative to OpenSearch, Malcolm [may now be configured](https://github.com/idaholab/Malcolm/issues/258) to use a remote [Elasticsearch](https://www.elastic.co/elasticsearch/) cluster with its own instance of [Kibana](https://www.elastic.co/kibana). This configuration is intended for users that already have the Elastic stack deployed in their environments; OpenSearch is recommended for greenfield deployments.

The `OPENSEARCH_…` [environment variables in `opensearch.env`](malcolm-config.md#MalcolmConfigEnvVars) control whether Malcolm uses its own local OpenSearch instance (`opensearch-local`), a remote OpenSearch instance (`opensearch-remote`) or a remote Elasticsearch instance (`elasticsearch-remote`) as its primary data store. The configuration portion of Malcolm install script ([`./scripts/configure`](malcolm-hedgehog-e2e-iso-install.md#MalcolmConfig)) can help users configure these options.

**Primary Document Store** is under **Runtime Settings** → **Document Store Settings** (on the **Runtime** tab, in the **Document Store** group, in the graphical interface). For example, to use the default standalone configuration, select `opensearch-local` for **Primary Document Store**:
```
…
├── 6. Runtime Settings
│   ├── 7. Containers Settings
│   ├── 8. Resources Settings
│   └── 9. Document Store Settings
│       ├── 10. Dark Mode for Dashboards (current: Yes)
│       ├── 11. Forward Logs to Remote Secondary Store (current: No)
│       └── 12. Primary Document Store (current: opensearch-local)
…
```

To use a remote OpenSearch cluster, select `opensearch-remote`, then set its URL and the account Malcolm uses to connect to it (see [**Authentication and authorization for remote data store clusters**](#OpenSearchAuth) below):

```
…
│   └── 9. Document Store Settings
│       ├── 10. Dark Mode for Dashboards (current: Yes)
│       ├── 11. Forward Logs to Remote Secondary Store (current: No)
│       └── 12. Primary Document Store (current: opensearch-remote)
│           ├── 13. Primary OpenSearch/Elasticsearch URL (current: https://malcolm.home.arpa:9200)
│           ├── 14. Primary OpenSearch/Elasticsearch Username (current: servicedb)
│           ├── 15. Primary OpenSearch/Elasticsearch Password (current: ********)
│           └── 16. Verify SSL for Primary Document Store (current: No)
…
```

To use a remote Elasticsearch cluster and Kibana, select `elasticsearch-remote`, which also asks for the Kibana URL:

```
…
│   └── 9. Document Store Settings
│       ├── 10. Dashboards/Kibana URL (current: https://kibana.home.arpa:5601)
│       ├── 11. Forward Logs to Remote Secondary Store (current: No)
│       └── 12. Primary Document Store (current: elasticsearch-remote)
│           ├── 13. Primary OpenSearch/Elasticsearch URL (current: https://elasticsearch.home.arpa:9200)
│           ├── 14. Primary OpenSearch/Elasticsearch Username (current: servicedb)
│           ├── 15. Primary OpenSearch/Elasticsearch Password (current: ********)
│           └── 16. Verify SSL for Primary Document Store (current: No)
…
```

Whether the primary data store is a locally maintained single-node instance or is a remote cluster, Malcolm can additionally be configured to forward logs to a secondary remote OpenSearch or Elasticsearch instance. The `OPENSEARCH_SECONDARY_…` [environment variables in `opensearch.env`](malcolm-config.md#MalcolmConfigEnvVars) control this behavior. Configuration of a remote secondary data store is similar to that of a remote primary data store: enable **Forward Logs to Remote Secondary Store**, then select the **Secondary Document Store** type and set its URL and account:

```
…
Enter item number or action: 11
Forward Logs to Remote Secondary Store (current: No)
Forward Logstash logs to a secondary remote document store? (y / N): y
…
Enter item number or action: 12
Secondary Document Store (current: empty)
1: opensearch-remote
2: elasticsearch-remote
Enter choice number: 1
…
│   └── 9. Document Store Settings
│       ├── 10. Dark Mode for Dashboards (current: Yes)
│       ├── 11. Forward Logs to Remote Secondary Store (current: Yes)
│       │   └── 12. Secondary Document Store (current: opensearch-remote)
│       │       ├── 13. Secondary OpenSearch/Elasticsearch URL (current: https://10.0.0.130:9200)
│       │       ├── 14. Secondary OpenSearch/Elasticsearch Username (current: remotedb)
│       │       ├── 15. Secondary OpenSearch/Elasticsearch Password (current: ********)
│       │       └── 16. Verify SSL for Secondary Document Store (current: No)
│       └── 17. Primary Document Store (current: opensearch-local)
…
```

## <a name="OpenSearchAuth"></a>Authentication and authorization for remote data store clusters

In addition to setting the environment variables in [`opensearch.env`](malcolm-config.md#MalcolmConfigEnvVars) as described above, users must provide Malcolm with credentials for it to communicate with remote OpenSearch and Elasticsearch instances. These credentials are stored in the Malcolm installation directory as `.opensearch.primary.curlrc` and `.opensearch.secondary.curlrc` for the primary and secondary data store connections, respectively, and are bind-mounted into the containers that need to communicate with OpenSearch/Elasticsearch. Malcolm writes these [cURL-formatted](https://everything.curl.dev/cmdline/configfile) config files from the **Primary OpenSearch/Elasticsearch Username** and **Primary OpenSearch/Elasticsearch Password** settings under **Primary Document Store** in its configuration (and the corresponding **Secondary** settings under **Secondary Document Store**), next to the URL and certificate validation settings described above. The **Test Connection** action there checks the credentials against the remote instance. These settings, and whether each connection verifies the remote instance's certificate, are part of the [authentication settings](authsetup.md#AuthSetup) as well, so `./scripts/auth_setup` lists them at the end and can change them without going through the rest of the configuration. The passwords are typed twice and shown masked.

These files are created with permissions such that only the user account running Malcolm can access them:

```
$ ls -la .opensearch.*.curlrc
-rw------- 1 user user 36 Aug 22 14:17 .opensearch.primary.curlrc
-rw------- 1 user user 35 Aug 22 14:18 .opensearch.secondary.curlrc
```

One caveat with Malcolm using a remote OpenSearch as its primary document store is that the accounts used to access Malcolm's [web interfaces](quickstart.md#UserInterfaceURLs), particularly [OpenSearch Dashboards](dashboards.md#Dashboards), are passed directly through to OpenSearch itself. For this reason, both Malcolm and the remote primary OpenSearch instance must have the same account information. The easiest way to accomplish this is to use an Active Directory/LDAP server that both [Malcolm](authsetup.md#AuthLDAP) and [OpenSearch](https://opensearch.org/docs/latest/security-plugin/configuration/ldap/) use as a common authentication backend.

See the OpenSearch documentation on [access control](https://opensearch.org/docs/latest/security-plugin/access-control/index/) or the Elasticsearch documentation on [user authorization](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html) for more information.
