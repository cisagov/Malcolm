# <a name="AuthSetup"></a>Configure authentication

* [Configure authentication](#AuthSetup)
    - [Local account management](#AuthBasicAccountManagement)
    - [Lightweight Directory Access Protocol (LDAP) authentication](#AuthLDAP)
        + [LDAP connection security](#AuthLDAPSecurity)
    - [Keycloak](#AuthKeycloak)
        + [Using a remote Keycloak instance](#AuthKeycloakRemote)
        + [Using the embedded Keycloak instance](#AuthKeycloakEmbedded)
        + [Known Limitation with Hedgehog Linux](#AuthKeycloakHedgehog)
        + [Groups and roles](#AuthKeycloakGroupsRoles)
            * [Role-based access control](#AuthKeycloakRBAC)
            * [System-wide required user groups and realm roles](#AuthKeycloakReqGroupsRoles)
            * [Configuring Keycloak to pass groups and roles to Malcolm](#AuthKeycloakGroupsAndRolesConfig)
    - [TLS certificates](#TLSCerts)
    - [Settings files and scripted setup](#CommandLineConfig)
* [Log Out of Malcolm](#LoggingOut)

Malcolm requires authentication to access the [user interface](quickstart.md#UserInterfaceURLs). [Nginx](https://nginx.org/) can authenticate users with either local TLS-encrypted HTTP basic authentication or a remote Lightweight Directory Access Protocol (LDAP) authentication server.

With the local basic authentication method, user accounts are managed by Malcolm and can be created, modified, and deleted using a [user management web interface](#AuthBasicAccountManagement). This method is suitable in instances where accounts and credentials do not need to be synced across many Malcolm installations.

LDAP authentication is managed on a remote directory service, such as a [Microsoft Active Directory Domain Services](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview) or [OpenLDAP](https://www.openldap.org/).

Keycloak authentication can either be managed by Malcolm's [embedded Keycloak](#AuthKeycloakEmbedded) instance, or it can be [managed by a remote Keycloak](#AuthKeycloakRemote) instance.

Malcolm's authentication method is defined in the [`auth-common.env` configuration file](malcolm-config.md#MalcolmConfigEnvVars) file with the `NGINX_AUTH_MODE` environment variable: valid values are `basic` (or `true` for legacy compatibility), to use [TLS-encrypted HTTP basic](#AuthBasicAccountManagement) authentication (default); `ldap` (or `false` for legacy compatibility) to use [Lightweight Directory Access Protocol (LDAP)](#AuthLDAP) authentication; `keycloak` to use [authentication managed by Malcolm's embedded Keycloak](#AuthKeycloakEmbedded) instance;  `keycloak_remote` to use [authentication managed by a remote Keycloak](#AuthKeycloakRemote) instance; or, `no_authentication` to disable authentication.

Authentication is configured in the **Authentication** section of [Malcolm's configuration](malcolm-config.md#ConfigAndTuning) (**Authentication Settings** in the text-based interface). `./scripts/configure` shows it along with the rest of the configuration. `./scripts/auth_setup` opens only the authentication settings (it runs `./scripts/install.py --auth`) and leaves the rest of the configuration as it is. If authentication files are missing when Malcolm is started from a terminal, `./scripts/start` opens the authentication settings first, and Malcolm won't start until those files exist.

The authentication settings are used to:

* choose the authentication method
* define the local Malcolm administrator account username and password (these credentials are only used for basic authentication, not LDAP or Keycloak)
    * only a hash of the password is stored, so the password can't be shown again; leaving it blank keeps the current one
* configure [LDAP](#AuthLDAP) connection security or [Keycloak](#AuthKeycloak), if either is used
* store the password hash secret and WISE configuration code shared by Malcolm's and Hedgehog Linux's [Arkime](arkime.md#Arkime) instances (the **Arkime** group)
* [store the username/password](https://opensearch.org/docs/latest/monitoring-plugins/alerting/monitors/#authenticate-sender-account) for [OpenSearch Alerting email sender accounts](https://opensearch.org/docs/latest/monitoring-plugins/alerting/monitors/#create-destinations) (the **Email Alert Sender** group)
    * these values are stored securely in the OpenSearch keystore file `opensearch/opensearch.keystore` and aren't shown again
* replace existing self-signed certificates or internal passwords (**Regenerate Certificates or Passwords**)

When the configuration is saved, Malcolm creates whatever is still missing, and keeps what already exists unless it was selected under **Regenerate Certificates or Passwords**:

* the self-signed certificates used for HTTPS access
    * key and certificate files are located in the `nginx/certs/` directory
* the self-signed certificates used by a remote log forwarder (see the `BEATS_SSL` environment variable in [`beats-common.env`](malcolm-config.md#MalcolmConfigEnvVars))
    * certificate authority, certificate, and key files for Malcolm's Logstash instance are located in the `logstash/certs/` directory
    * certificate authority, certificate, and key files to be copied to and used by the remote log forwarder are located in the `filebeat/certs/` directory; a [Hedgehog Linux](live-analysis.md#Hedgehog) sensor receives a copy of them in its own `filebeat/certs/` directory, usually with [`./scripts/transfer_certs`](malcolm-hedgehog-e2e-iso-install.md#HedgehogCommConfig)
* the internal passwords Malcolm's components use with each other (PostgreSQL, NetBox, Valkey, the local OpenSearch instance, and the database of the [embedded Keycloak](#AuthKeycloakEmbedded) instance if it's used)
* a sample LDAP configuration file, `nginx/nginx_ldap.conf`, if [LDAP](#AuthLDAP) is used

Credentials for services Malcolm connects to are configured next to those services' URLs: the account for a remote [OpenSearch or Elasticsearch instance](opensearch-instances.md#OpenSearchInstance) under **Primary Document Store** (or **Secondary Document Store**) along with whether to verify its certificate, and the API token for a remote [NetBox](asset-interaction-analysis.md#AssetInteractionAnalysis) instance under **NetBox Mode**. `./scripts/auth_setup` lists them at the end of its authentication settings, so they can be changed there as well.

See [the **the end-to-end Malcolm installation example**](malcolm-hedgehog-e2e-iso-install.md#MalcolmAuthSetup) for a step-by-step guide to setting up authentication.

## <a name="AuthBasicAccountManagement"></a>Local account management

The **Administrator Username** and **Administrator Password** [authentication settings](#AuthSetup) define the administrator account. Once Malcolm is running, the administrator account can be used to manage other user accounts via a **Malcolm User Management** page at **https://localhost/auth** if connecting locally.

Malcolm user accounts can be used to access the [interfaces](quickstart.md#UserInterfaceURLs) of all of its [components](components.md#Components), including Arkime. Arkime uses its own internal database of user accounts, so when a Malcolm user account logs in to Arkime for the first time, Malcolm creates a corresponding Arkime user account automatically. This being the case, it is *not* recommended to use the Arkime **Users** settings page or change the password via the **Password** form under the Arkime **Settings** page, as those settings would not be consistently used across Malcolm.

Users may change their passwords via the **Malcolm User Management** page by clicking **User Self Service**.

When forwarding data from a [Hedgehog Linux](live-analysis.md#Hedgehog) sensor, the administrator should go to the **Malcolm User Management** page (**https://﹤Malcolm host or IP address﹥/auth**) and create a service account for the sensor to use. The sensor's Arkime `capture` sends session data to Malcolm's OpenSearch instance and queries Malcolm's [WISE service](arkime.md#ArkimeWISE) with these credentials. They're entered on the sensor as **Primary OpenSearch/Elasticsearch Username** and **Primary OpenSearch/Elasticsearch Password** during its [configuration](malcolm-hedgehog-e2e-iso-install.md#HedgehogCommConfig).

Create this service account *even if* Malcolm's normal user authentication method is [LDAP](#AuthLDAP) or [Keycloak](#AuthKeycloak). Hedgehog Linux always connects to Malcolm over HTTP(S) basic authentication using this local account, while people signing in to Malcolm's interfaces keep using LDAP or Keycloak as usual. See [**Known Limitation with Hedgehog Linux**](#AuthKeycloakHedgehog) for how this fits alongside Keycloak.

## <a name="AuthLDAP"></a>Lightweight Directory Access Protocol (LDAP) authentication

The [nginx-auth-ldap](https://github.com/kvspb/nginx-auth-ldap) module serves as the interface between Malcolm's [Nginx](https://nginx.org/) web server and a remote LDAP server. When the configuration is first saved with `ldap` as the authentication method, a sample LDAP configuration file is created at `nginx/nginx_ldap.conf`. Its contents depend on the **LDAP Server Type** setting (`winldap` for Microsoft Active Directory, or `openldap` for OpenLDAP, glauth, etc.).

```
# This is a sample configuration for the ldap_server section of nginx.conf.
# Yours will vary depending on how your Active Directory/LDAP server is configured.
# See https://github.com/kvspb/nginx-auth-ldap#available-config-parameters for options.

ldap_server ad_server {
  url "ldap://ds.example.com:3268/DC=ds,DC=example,DC=com?sAMAccountName?sub?(objectClass=person)";

  binddn "bind_dn";
  binddn_passwd "bind_dn_password";

  group_attribute member;
  group_attribute_is_dn on;
  require group "CN=Malcolm,CN=Users,DC=ds,DC=example,DC=com";
  require valid_user;
  satisfy all;
}

auth_ldap_cache_enabled on;
auth_ldap_cache_expiration_time 10000;
auth_ldap_cache_size 1000;
```

This file is mounted into the `nginx` container when Malcolm is started to provide connection information for the LDAP server.

The contents of `nginx_ldap.conf` will vary depending on how the LDAP server is configured. Some of the [available parameters](https://github.com/kvspb/nginx-auth-ldap#available-config-parameters) in that file include:

* **`url`** - the `ldap://` or `ldaps://` connection URL for the remote LDAP server, which has the [following syntax](https://www.ietf.org/rfc/rfc2255.txt): `ldap[s]://<hostname>:<port>/<base_dn>?<attributes>?<scope>?<filter>`
* **`binddn`** and **`binddn_password`** - the account credentials used to query the LDAP directory
* **`group_attribute`** - the group attribute name that contains the member object (e.g., `member` or `memberUid`)
* **`group_attribute_is_dn`** - whether or not to search for the user's full distinguished name as the value in the group's member attribute
* **`require`** and **`satisfy`** - `require user`, `require group` and `require valid_user` can be used in conjunction with `satisfy any` or `satisfy all` to limit the users that are allowed to access the Malcolm instance

Before starting Malcolm, edit `nginx/nginx_ldap.conf` according to the specifics of your LDAP server and directory tree structure. Using a LDAP search tool such as [`ldapsearch`](https://www.openldap.org/software/man.cgi?query=ldapsearch) in Linux or [`dsquery`](https://social.technet.microsoft.com/wiki/contents/articles/2195.active-directory-dsquery-commands.aspx) in Windows may be of help as you formulate the configuration. Your changes should be made within the curly braces of the `ldap_server ad_server { … }` section. You can troubleshoot configuration file syntax errors and LDAP connection or credentials issues by running `./scripts/logs` (or `docker compose logs nginx`) and examining the output of the `nginx` container.

Note that as an alternative to the nginx LDAP integration described in this section, [Keycloak](#AuthKeycloak) can also be configured to [federate one or more LDAP servers](https://www.keycloak.org/docs/latest/server_admin/index.html#_ldap).

### <a name="AuthLDAPSecurity"></a>LDAP connection security

Authentication over LDAP can be done using one of three methods, [two of which](https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/8e73932f-70cf-46d6-88b1-8d9f86235e81) offer data confidentiality protection: 

* **StartTLS** - the [standard extension](https://tools.ietf.org/html/rfc2830) to the LDAP protocol to establish an encrypted SSL/TLS connection within an already established LDAP connection
* **LDAPS** - a commonly used (though unofficial and considered deprecated) method in which SSL negotiation takes place before any commands are sent from the client to the server
* **Unencrypted** (cleartext) (***not recommended***)

In addition to the `NGINX_AUTH_MODE` environment variable being set to `ldap` in the [`auth-common.env` configuration file](malcolm-config.md#MalcolmConfigEnvVars) file, the `NGINX_LDAP_TLS_STUNNEL` environment variable (set by the **Use StartTLS for LDAP** authentication setting) is used in conjunction with the values in `nginx/nginx_ldap.conf` to define the LDAP connection security level. Use the following combinations of values to achieve the connection security methods above, respectively:

* **StartTLS**
    - `NGINX_LDAP_TLS_STUNNEL` set to `true` in [`auth-common.env`](malcolm-config.md#MalcolmConfigEnvVars)
    - `url` should begin with `ldap://` and its port should be either the default LDAP port (389) or the default Global Catalog port (3268) in `nginx/nginx_ldap.conf` 
* **LDAPS**
    - `NGINX_LDAP_TLS_STUNNEL` set to `false` in [`auth-common.env`](malcolm-config.md#MalcolmConfigEnvVars)
    - `url` should begin with `ldaps://` and its port should be either the default LDAPS port (636) or the default LDAPS Global Catalog port (3269) in `nginx/nginx_ldap.conf` 
* **Unencrypted** (clear text) (***not recommended***)
    - `NGINX_LDAP_TLS_STUNNEL` set to `false` in [`auth-common.env`](malcolm-config.md#MalcolmConfigEnvVars)
    - `url` should begin with `ldap://` and its port should be either the default LDAP port (389) or the default Global Catalog port (3268) in `nginx/nginx_ldap.conf` 

For encrypted connections (whether using **StartTLS** or **LDAPS**), Malcolm will require and verify certificates when one or more trusted CA certificate files are placed in the `nginx/ca-trust/` directory. Otherwise, any certificate presented by the domain server will be accepted.

## <a name="AuthKeycloak"></a>Keycloak

Malcolm can utilize Keycloak, an identity and access management (IAM) tool, to provide a more robust authentication and authorization experience, including single sign-on (SSO) functionality.

The guides in this section cover configuring Malcolm to use Keycloak for authentication, but do not go into the details of the many capabilities Keycloak provides, including [identity providers](https://www.keycloak.org/docs/latest/server_admin/index.html#_identity_broker), [SSO protocols](https://www.keycloak.org/docs/latest/server_admin/index.html#sso-protocols), [federate one or more LDAP or Kerberos servers](https://www.keycloak.org/docs/latest/server_admin/index.html#_user-storage-federation), and more. Refer to the Keycloak [Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/index.html) for information on these and other topics.

### <a name="AuthKeycloakRemote"></a>Using a remote Keycloak instance

This section outlines how to use an existing Keycloak instance managed separately from Malcolm. See [**Using the embedded Keycloak instance**](#AuthKeycloakEmbedded) for how to configure Malcolm to use its own embedded Keycloak instance. In addition to the `NGINX_AUTH_MODE` variable in `auth-common.env` described above, Malcolm uses [environment variables](malcolm-config.md#MalcolmConfigEnvVars) in `keycloak.env` to configure its use of Keycloak.

1. During [configuration](malcolm-hedgehog-e2e-iso-install.md#MalcolmConfig), check **IPv4 for nginx Resolver Directive** and **IPv6 for nginx Resolver Directive** (under **Network Settings**). These configure the [resolver directive](https://nginx.org/en/docs/http/ngx_http_core_module.html#resolver) for Malcolm's nginx reverse proxy. Note that this selection does not affect Malcolm's ability to capture or inspect IPv4/IPv6 traffic: it is only used if and when nginx itself needs to resolve hostnames in the network in which Malcolm resides (for example, to resolve the Keycloak URL if Malcolm is configured to be accessible via a host name rather than an IP address). See related settings for nginx in the [`nginx.env`](malcolm-config.md#MalcolmConfigEnvVars) configuration file.

The next steps happen in the [authentication settings](#AuthSetup), in `./scripts/configure` or `./scripts/auth_setup`.

2. Set **Authentication Method** to `keycloak_remote` to use a remote Keycloak instance. The Keycloak settings appear under it.

![Malcolm authentication setup for remote Keycloak](./images/screenshots/malcolm-configure-gui-auth-keycloak-remote.png)

3. Set **Keycloak Realm** to the name of the Keycloak [realm](https://www.keycloak.org/docs/latest/server_admin/index.html#_configuring-realms) to use.

4. Set **Keycloak Redirect URI** to the relative path which is the Malcolm URI to which Keycloak will redirect users after a successful authentication. The default is `/index.html`, which will redirect users to the Malcolm landing page.

5. Set **Keycloak URL** to the URL to which Malcolm should direct authentication requests for Keycloak. This should be the URL of the existing Keycloak provider.

**Verify Keycloak SSL Certificate** controls whether Malcolm verifies the remote Keycloak's TLS certificate, which sets `KEYCLOAK_SSL_VERIFY` in `keycloak.env`. Verification is disabled by default to accommodate self-signed certificates, but enabling it is **strongly recommended**: without it, a host able to intercept traffic between Malcolm and the Keycloak instance could impersonate Keycloak and influence authentication decisions. If Keycloak's certificate is issued by a publicly-trusted certificate authority, no further steps are needed. Otherwise, place the issuing CA certificate (in PEM format) in Malcolm's `nginx/ca-trust/` directory before starting Malcolm. When verification is disabled, Malcolm's nginx container logs a warning at startup.

6. Set **Keycloak Client ID** and **Keycloak Client Secret** to the client ID and client secret that should be used by Malcolm to authenticate.

7. Optionally, set **Required Groups** and **Required Roles** to limit the set of users permitted to authenticate to Malcolm to those meeting those requirements. Blank values mean that no restriction of that type will be enforced. Multiple values may be specified as a comma-separated list. See [**System-wide required user groups and realm roles**](#AuthKeycloakReqGroupsRoles) below for more information. These restrictions are separate from [role-based access controls](#AuthKeycloakRBAC).

8. Save the configuration.

With the remote Keycloak configuration complete, [start Malcolm](running.md#Starting).

9. Run `./scripts/start` and wait a few minutes for Malcolm to start.

10. Open a web browser and navigate to the hostname or IP address where Malcolm can be reached (e.g., `https://malcolm.example.com`), which should redirect to the **Sign in to your account** Keycloak page provided by the remote Keycloak instance. Enter valid credentials, then click **Sign in**.

![Malcolm authentication via Keycloak](./images/screenshots/keycloak_final_login.png)

11. After successfully signing in, Keycloak redirects back to the Malcolm landing page.

![Redirected to the Malcolm landing page](./images/screenshots/keycloak_post_remote_login_landing.png)

### <a name="AuthKeycloakEmbedded"></a>Using the embedded Keycloak instance

Malcolm's embedded Keycloak image includes the `malcolm` login theme, extending Keycloak's built-in `keycloak.v2` forms. During bootstrap, it is selected only when the realm has no explicit login theme. Existing realm or client selections are preserved, and remote Keycloak instances are not modified. Set `KEYCLOAK_LOGIN_THEME` in `config/keycloak.env` to another installed theme, or leave it blank to skip automatic theme selection. This setting affects bootstrap only; it does not override subsequent choices in the admin console.

For an existing installation whose temporary bootstrap account has already been removed, select **Realm settings > Themes > Login theme > malcolm** in the Keycloak admin console and save. Select `keycloak.v2` to restore the upstream appearance. The account console, admin console, email templates and authentication flows remain inherited or unchanged. Theme assets are served locally, including Malcolm's existing SVG wordmark; no external fonts or scripts are added.

This section outlines how to configure an embedded Keycloak instance managed by Malcolm. See [**Using a remote Keycloak instance**](#AuthKeycloakRemote) for how to configure Malcolm to use a remote Keycloak instance already extant in the network infrastructure. In addition to the `NGINX_AUTH_MODE` variable in `auth-common.env` described above, Malcolm uses [environment variables](malcolm-config.md#MalcolmConfigEnvVars) in `keycloak.env` to configure its use of Keycloak.

As Keycloak is a much more full-featured authentication provider than the local basic authentication method, **configuring Malcolm's embedded Keycloak instance** is a bit more involved. The following steps outline how this is done.

1. During [configuration](malcolm-hedgehog-e2e-iso-install.md#MalcolmConfig), check **IPv4 for nginx Resolver Directive** and **IPv6 for nginx Resolver Directive** (under **Network Settings**). These configure the [resolver directive](https://nginx.org/en/docs/http/ngx_http_core_module.html#resolver) for Malcolm's nginx reverse proxy. Note that this selection does not affect Malcolm's ability to capture or inspect IPv4/IPv6 traffic: it is only used if and when nginx itself needs to resolve hostnames in the network in which Malcolm resides (for example, to resolve the Keycloak URL if Malcolm is configured to be accessible via a host name rather than an IP address). See related settings for nginx in the [`nginx.env`](malcolm-config.md#MalcolmConfigEnvVars) configuration file.

The next steps happen in the [authentication settings](#AuthSetup), in `./scripts/configure` or `./scripts/auth_setup`.

2. Set **Authentication Method** to `keycloak` to use Malcolm's embedded Keycloak instance. The Keycloak settings appear under it. When the configuration is saved, Malcolm generates the internal password for Keycloak's PostgreSQL database if it doesn't exist yet.

![Malcolm authentication setup for embedded Keycloak](./images/screenshots/malcolm-configure-gui-auth-keycloak-local.png)

3. Set **Keycloak Realm** to the name of the Keycloak [realm](https://www.keycloak.org/docs/latest/server_admin/index.html#_configuring-realms) to use. The default, as defined by Keycloak itself, is [`master`](https://www.keycloak.org/docs/latest/server_admin/index.html#the-master-realm).

4. Set **Keycloak Redirect URI** to the relative path which is the Malcolm URI to which Keycloak will redirect users after a successful authentication. The default is `/index.html`, which will redirect users to the Malcolm landing page.

5. Set **Keycloak URL** to the URL to which Malcolm should direct authentication requests for Keycloak. Since this guide is to configure the embedded Keycloak instance, the host portion of the URL should be the hostname or IP address at which Malcolm is available, followed by **/keycloak** (e.g., `https://malcolm.example.com/keycloak`).

6. When configuring Keycloak for the first time, a Keycloak client has not yet been created, and its secret has not yet been generated. Set **Keycloak Client ID** to the [client](https://www.keycloak.org/docs/latest/server_admin/index.html#core-concepts-and-terms) ID to be automatically created when Keycloak first starts up. Leave **Keycloak Client Secret** blank for now.

7. Optionally, set **Required Groups** and **Required Roles** to limit the set of users permitted to authenticate to Malcolm to those meeting those requirements. Blank values mean that no restriction of that type will be enforced. Multiple values may be specified as a comma-separated list. See [**System-wide required user groups and realm roles**](#AuthKeycloakReqGroupsRoles) below for more information. These restrictions are separate from [role-based access controls](#AuthKeycloakRBAC).

8. When Keycloak starts up for the first time and no users exist, it will [bootstrap](https://www.keycloak.org/server/bootstrap-admin-recovery) a temporary admin account with the username and password given in **Keycloak Bootstrap Admin Username** and **Keycloak Bootstrap Admin Password**. These values will only be used once, after which it is recommended to delete this temporary account in the Keycloak user management interface.

9. Save the configuration.

With the initial configuration complete, [start Malcolm](running.md#Starting).

10. Run `./scripts/start` and wait a few minutes for Malcolm to start.

11. Open a web browser and enter the Keycloak URL specified above (i.e., the hostname or IP address at which Malcolm is available followed by **/keycloak**), then log in with the bootstrap username and password. Navigating to any other Malcolm URI will result in a "client not found" error until the Keycloak configuration is finished.

![Bootstrap admin login](./images/screenshots/keycloak_bootstrap_login.png)

12. Once logged in, Keycloak warns "You are logged in as a temporary admin user. To harden security, create a permanent admin account and delete the temporary one." Navigate to the **Users** page under **Manage** on the navigation sidebar, then click **Add user**.

![Add a new Keycloak admin user](./images/screenshots/keycloak_add_user.png)

13. The **Create user** page requires that a username for the new admin user be provided. Other details such as name and email may also be supplied. Click **Create** after providing these details.

![Provide Keycloak admin user details](./images/screenshots/keycloak_add_user_details.png)

14. Once the new user has been created, navigate to the **Credentials** tab in the user details screen for the new user, and click **Set password**. Set a password for the newly created user.

![Provide Keycloak admin user details](./images/screenshots/keycloak_set_admin_password.png)

15. Navigate to the **Role mapping** tab and click the **Assign role** button. Select **Filter by realm roles**, then check the box next to the **admin** role, then click **Assign**, after which the **User role mapping successfully updated** confirmation will appear.

![Assign admin user role](./images/screenshots/keycloak_assign_admin_role.png)

16. In the upper-right hand corner of the page, click on the username for the temporary admin account and select **Sign out**.

17. Sign in again with the username and password for the new admin user created in the previous steps.

18. Once again, navigate to the **Users** page under **Manage** on the navigation sidebar. Select the temporary bootstrap admin user account and click **Delete user**, then confirm by clicking **Delete**.

![Deleting the temporary bootstrap user](./images/screenshots/keycloak_delete_bootstrap_user.png)

During startup, Malcolm's embedded Keycloak instance will automatically create and configure a Keycloak [client](https://www.keycloak.org/docs/latest/server_admin/index.html#core-concepts-and-terms) using the value in `KEYCLOAK_CLIENT_ID` as its name, which will be used by Malcolm's nginx reverse proxy to handle user authentication. To create additional clients (optional), follow steps 19 through 22. Otherwise, continue with step 23.

19. Navigate to the **Clients** page under **Manage** on the navigation sidebar and click **Create client**.

![Creating a new client](./images/screenshots/keycloak_clients_page.png)

20. Provide a **Client ID** (e.g., `malcolm` or `myclient`) to identify the new client, then click **Next**.

![Client ID](./images/screenshots/keycloak_create_client_1.png)

21. Enable **Client authentication**, then click **Next**.

![Client authentication](./images/screenshots/keycloak_create_client_2.png)

22. Under **Login settings** provide the following values, replacing `malcolm.example.com` with the hostname or IP address of the Malcolm instance. Then click **Save**.
    * **Root URL**: `https://malcolm.example.com`
    * **Home URL**: `https://malcolm.example.com`
    * **Valid redirect URIs**: `/*`
    * **Valid post logout redirect URIs**: `https://malcolm.example.com/keycloak`
    * **Web origins**: `https://malcolm.example.com`

![Client login settings](./images/screenshots/keycloak_create_client_3.png)

23. From the **Client details** page for the new client, click the **Credentials** tab. Copy the **Client Secret** to the clipboard or make note of it so that it can be used in the following step.

![Client secret](./images/screenshots/keycloak_client_secret.png)

24. Return to a command prompt in the Malcolm installation directory and run `./scripts/auth_setup`.

25. Leave the realm, redirect URI, and Keycloak URL unchanged. Set **Keycloak Client ID** and **Keycloak Client Secret** to the client ID and the secret copied in the previous step, then save. The bootstrap username and password can be left unchanged, as they won't be used again.

![Malcolm authentication setup for embedded Keycloak with client secret](./images/screenshots/malcolm-configure-gui-auth-keycloak-local-client-secret.png)

26. The `nginx-proxy` container needs to be updated with these new values. Restart the `nginx-proxy` container by running `./scripts/restart -s nginx-proxy` (pressing CTRL+C to interrupt the debug log output once the service has restarted), or [restart Malcolm](running.md#StopAndRestart) entirely.

```
/scripts/restart -s nginx-proxy
Stopped Malcolm's ['nginx-proxy'] services

Removed Malcolm's ['nginx-proxy'] services

NAME                    IMAGE                                          COMMAND                  SERVICE       CREATED        STATUS                                     PORTS
malcolm-nginx-proxy-1   ghcr.io/idaholab/malcolm/nginx-proxy:{{ site.malcolm.version }}   "/sbin/tini -- /usr/…"   nginx-proxy   1 second ago   Up Less than a second (health: starting)

nginx-proxy-1  | root
nginx-proxy-1  | uid=0(root) gid=0(root) groups=0(root),0(root),1(bin),2(daemon),3(sys),4(adm),6(disk),10(wheel),11(floppy),20(dialout),26(tape),27(video)
nginx-proxy-1  | 2025-03-11 17:29:02,866 INFO Set uid to user 0 succeeded
nginx-proxy-1  | 2025-03-11 17:29:02,873 INFO RPC interface 'supervisor' initialized
nginx-proxy-1  | 2025-03-11 17:29:02,873 CRIT Server 'unix_http_server' running without any HTTP authentication checking
nginx-proxy-1  | 2025-03-11 17:29:02,873 INFO supervisord started with pid 37
nginx-proxy-1  | 2025-03-11 17:29:03,876 INFO spawned: 'logaccess' with pid 111
nginx-proxy-1  | 2025-03-11 17:29:03,878 INFO spawned: 'logerrors' with pid 112
nginx-proxy-1  | 2025-03-11 17:29:03,879 INFO spawned: 'nginx' with pid 113
nginx-proxy-1  | 2025-03-11 17:29:14,283 INFO success: logaccess entered RUNNING state, process has stayed up for > than 10 seconds (startsecs)
nginx-proxy-1  | 2025-03-11 17:29:14,283 INFO success: logerrors entered RUNNING state, process has stayed up for > than 10 seconds (startsecs)
nginx-proxy-1  | 2025-03-11 17:29:14,283 INFO success: nginx entered RUNNING state, process has stayed up for > than 10 seconds (startsecs)
^C
```

27. Open a web browser and navigate to the hostname or IP address where Malcolm can be reached (e.g., `https://malcolm.example.com`), which should redirect to the **Sign in to your account** Keycloak page. Enter the username and password for the user created above, then click **Sign in**.

![Malcolm authentication via Keycloak](./images/screenshots/keycloak_final_login.png)

28. After successfully signing in, Keycloak redirects back to the Malcolm landing page. Additional users can now be added by navigating to Keycloak (by clicking the **👤 Keycloak Authentication** link) and repeating steps 12 through 14 for each new user to be added.

![Redirected to the Malcolm landing page](./images/screenshots/keycloak_post_login_landing.png)

### <a name="AuthKeycloakHedgehog"></a>Known Limitation with Hedgehog Linux

Due to known compatibility issues between Arkime capture on [Hedgehog Linux](live-analysis.md#Hedgehog), Malcolm's nginx reverse proxy, and Keycloak, special authentication handling is required when using a [local OpenSearch instance](opensearch-instances.md#OpenSearchInstance) exposed to external hosts as well as Malcolm's instance of Arkime's [WISE service](arkime.md#ArkimeWISE).

For the WISE service, and if Malcolm is using a local OpenSearch service (typically accessible via port 9200/tcp), [HTTP basic](#AuthBasicAccountManagement) authentication must be enabled for those endpoints — even when Keycloak is selected as Malcolm's primary authentication method.

When specifying the remote Malcolm aggregator credentials on Hedgehog Linux (**Primary OpenSearch/Elasticsearch Username** and **Primary OpenSearch/Elasticsearch Password** in its configuration), use the Malcolm credentials described in the [**Local Account Management**](#AuthBasicAccountManagement) section — *not* Keycloak credentials. In this setup:

* The basic administrator account is used to manage other basic accounts via the **Malcolm User Management** page (https://﹤Malcolm host or IP address﹥/auth).
* These basic credentials apply *only* to Malcolm's OpenSearch API and Arkime WISE endpoints.

This limitation does not apply if Malcolm is connected to a remote OpenSearch or Elasticsearch [instance](opensearch-instances.md#OpenSearchInstance).

### <a name="AuthKeycloakGroupsRoles"></a>Groups and roles

Malcolm can use Keycloak's realm roles to implement [role-based access controls](#AuthKeycloakRBAC). It can also use realm roles or user groups as the basis for [system-wide authentication requirements](#AuthKeycloakReqGroupsRoles).

Groups can be managed in Keycloak by selecting the appropriate realm from the drop down at the top of the navigation panel and selecting **Groups** under **Manage**.

![Groups](./images/screenshots/keycloak_groups.png)

Users can be joined to groups by clicking on a username on the Keycloak **Users** page, selecting the **Groups** tab, then clicking **Join Group**.

![User group membership](./images/screenshots/keycloak_user_groups.png)

Realm roles can be managed in Keycloak by selecting the appropriate realm from the drop down at the top of the navigation panel and selecting **Realm roles** under **Manage**.

![Realm roles](./images/screenshots/keycloak_realm_roles.png)

Users can be assigned realm roles by clicking on a username on the Keycloak **Users** page, selecting the **Role mapping** tab, then clicking **Assign role**. Select **Filter by realm roles**, then check the box next to the desired role(s), then click **Assign**, after which the **User role mapping successfully updated** confirmation will appear.

![User realm role assignment](./images/screenshots/keycloak_user_realm_roles.png)

For a discussion of roles vs. groups, see [**Assigning permissions using roles and groups**](https://www.keycloak.org/docs/latest/server_admin/index.html#assigning-permissions-using-roles-and-groups) in the Keycloak Server Administration Guide.

#### <a name="AuthKeycloakRBAC"></a>Role-based access control

Role-based access control is only available when the authentication method is `keycloak` or `keycloak_remote`. With other authentication methods such as [HTTP basic](#AuthBasicAccountManagement) or [LDAP](#AuthLDAP), or when role-based access control is disabled, all Malcolm users effectively have administrator privileges.

With **Authentication Method** set to `keycloak` or `keycloak_remote` in the [authentication settings](#AuthSetup), enable **Role-Based Access Control**, which sets `ROLE_BASED_ACCESS` in [`auth-common.env`](malcolm-config.md#MalcolmConfigEnvVars). The names of the realm roles Malcolm uses are defined in Keycloak or `auth-common.env`.

![Malcolm with Keycloak and RBAC](./images/screenshots/malcolm-configure-gui-auth-keycloak-rbac.png)

`auth-common.env` contains the [environment variables]({{ site.github.repository_url }}/blob/{{ site.github.build_revision }}/config/auth-common.env.example) that define the names of Malcolm's "back-end" roles which are in turn mapped to roles used internally by Malcolm's several components (e.g., NetBox, OpenSearch, etc.). When using Malcolm's [embedded Keycloak](#AuthKeycloakEmbedded) instance realm roles with these names are automatically created when Keycloak starts up. When using a [remote Keycloak instance](#AuthKeycloakRemote) the user must create these realm roles manually.

These environment variables are divided into two sections:

* General access roles
    * `ROLE_ADMIN` - Unrestricted administrator access
    * `ROLE_READ_ACCESS` - Read-only access across all Malcolm components
    * `ROLE_READ_WRITE_ACCESS` - Read/write access across all Malcolm components, excluding some administrator functions
* Fine-grained roles
    * `ROLE_ARKIME_ADMIN` - Maps to Arkime's [built-in](https://arkime.com/roles) `arkimeAdmin` and `dbAdmin` roles
    * `ROLE_ARKIME_READ_ACCESS` - Maps to a [custom Arkime role](https://arkime.com/settings#user-role-mappings) with read-only Viewer access
    * `ROLE_ARKIME_READ_WRITE_ACCESS` - Maps to a custom Arkime role with read/write Viewer access
    * `ROLE_ARKIME_PCAP_ACCESS` - Maps to a custom Arkime role with access to viewing/exporting PCAP payloads in Viewer
    * `ROLE_ARKIME_HUNT_ACCESS` - Maps to a custom Arkime role with access to [Hunt](arkime.md#ArkimeHunt) (packet search) in Viewer
    * `ROLE_ARKIME_WISE_READ_ACCESS` - Maps to Arkime's built-in `wiseUser` role
    * `ROLE_ARKIME_WISE_READ_WRITE_ACCESS` - Maps to Arkime's built-in `wiseAdmin` role
    * `ROLE_DASHBOARDS_READ_ACCESS` - Read-only access to [OpenSearch Dashboards](dashboards.md#Dashboards) visualizations, but not all Dashboards apps
    * `ROLE_DASHBOARDS_READ_ALL_APPS_ACCESS` - Read-only access to all OpenSearch Dashboards visualizations and apps
    * `ROLE_DASHBOARDS_READ_WRITE_ACCESS` - Read/write access to OpenSearch Dashboards visualizations, but not all Dashboards apps
    * `ROLE_DASHBOARDS_READ_WRITE_ALL_APPS_ACCESS` - Read/write access to OpenSearch Dashboards visualizations and apps
    * `ROLE_EXTRACTED_FILES` - Access to [extracted file downloads](file-scanning.md#ZeekFileExtractionUI)
    * `ROLE_NETBOX_READ_ACCESS` - Read-only access to [NetBox](asset-interaction-analysis.md#AssetInteractionAnalysis)
    * `ROLE_NETBOX_READ_WRITE_ACCESS` - Read/write access to NetBox
    * `ROLE_UPLOAD` - Access to [upload artifact interface](upload.md#Upload)
    * `ROLE_CAPTURE_SERVICE` - Internal-use role for service account used by Arkime capture on remote [network sensor](live-analysis.md#Hedgehog)

Note that the general access roles are supersets of combinations of the fine-grained roles: e.g., the role named by the `ROLE_READ_ACCESS` variable includes read-only access to Dashboards, Arkime, and NetBox.

With role-based access control enabled, realm roles must exist that correspond to the names defined by these `ROLE_…` environment variables, and users must be [assigned those realm roles](#AuthKeycloakGroupsRoles) in order to use the Malcolm features to which they correspond. Users attempting to access features for which they are authorized will be presented with a ["forbidden"](https://en.wikipedia.org/wiki/HTTP_403) error message.

#### <a name="AuthKeycloakReqGroupsRoles"></a>System-wide required user groups and realm roles

As a simpler alternative to [role-based access control](#AuthKeycloakRBAC), Malcolm can be configured to require Keycloak-authenticated users to belong to groups and assigned realm roles, respectively. The values for these groups and/or roles are specified with the **Required Groups** and **Required Roles** [authentication settings](#AuthSetup) and are saved as `NGINX_REQUIRE_GROUP` and `NGINX_REQUIRE_ROLE` in the [`auth-common.env` configuration file](malcolm-config.md#MalcolmConfigEnvVars). An empty value for either of these settings means no restriction of that type is applied. Multiple values may be specified with a comma-separated list. These requirements are cumulative: users must match **all** of the items specified. Note that [LDAP authentication](#AuthLDAP) can also require group membership, but that is specified in `nginx_ldap.conf` by setting `require group` rather than in `auth-common.env`.

#### <a name="AuthKeycloakGroupsAndRolesConfig"></a>Configuring Keycloak to pass groups and roles to Malcolm

When using Malcolm's [embedded Keycloak](#AuthKeycloakEmbedded) instance, the default client is automatically created and configured. For [remote Keycloak instances](#AuthKeycloakRemote) or manually-created clients, Keycloak does not include group or realm role information in authentication tokens by default; clients must be configured to include this information in order for users to log in to Malcolm with group and/or role restrictions set. This can be done by navigating to the Keycloak **Clients** page, selecting the desired client, then clicking the **Client scopes** tab. Click on the name of the assigned client scope beginning with the client ID and ending in **-dedicated**, which will also have a description of "Dedicated scope and mappers for this client." Once on this **Clients** > **Client details** > **Dedicated scopes** screen, click the down arrow on the **Add mapper** button and select **By configuration**.

To include group information in the Keycloak token for this client, select **Group Membership** from the **Configure a new mapper** list. The important information to provide for this Group Membership mapper before clicking **Save** is:

* **Mapper type**: Group Membership
* **Name**: *provide any name for this mapper*
* **Token Claim Name**: `groups`
* **Full group path**: If set to **On**, users will need to include the full path for the group name(s) in `NGINX_REQUIRE_GROUP` (e.g., `/top/level1/malcolm_group`); if set to **Off**, just specify the group name (e.g., `malcolm_group`)
* **Add to ID token**: On
* **Add to access token**: On
* **Add to token introspection**: On

![Client group membership mapper](./images/screenshots/keycloak_client_group_membership_mapper.png)

To include user realm role information in the Keycloak token for this client, once again click the down arrow on the **Add mapper** button and select **Byte configuration**. Select **User Realm Role** from the **Configure a new mapper** list. The important information to provide for this User Realm Role mapper before clicking **Save** is:

* **Mapper type**: User Realm Role
* **Name**: *provide any name for this mapper*
* **Multivalued**: On
* **Token Claim Name**: `realm_access.roles`
* **Claim JSON Type**: String
* **Add to ID token**: On
* **Add to access token**: On
* **Add to token introspection**: On

![Client realm role mapper](./images/screenshots/keycloak_client_user_realm_role_mapper.png)

Once the mapper(s) have been created, the list of mappers on the **Clients** > **Client details** > **Dedicated scopes** page will look something like this:

![Client dedicated scopes](./images/screenshots/keycloak_client_dedicated_scopes.png)

## <a name="TLSCerts"></a>TLS certificates

When the configuration is first saved, a set of unique [self-signed](https://en.wikipedia.org/wiki/Self-signed_certificate) TLS certificates are created which are used to secure the connection between clients (e.g., your web browser) and Malcolm's browser-based interface. This is adequate for most Malcolm instances as they are often run locally or on internal networks, although your browser will most likely require users to add a security exception for the certificate when first connecting to Malcolm.

Another option is for users to generate their own certificates (or have them issued directly) and have them placed in the `nginx/certs/` directory. The certificate and key file should be named `cert.pem` and `key.pem`, respectively. Malcolm leaves existing certificates in place unless **New HTTPS Certificate** is selected under **Regenerate Certificates or Passwords** in the [authentication settings](#AuthSetup).

A third possibility is to use a third-party reverse proxy (e.g., [Traefik](https://doc.traefik.io/traefik/) or [Caddy](https://caddyserver.com/docs/quick-starts/reverse-proxy)) to handle the issuance of the certificates and to broker the connections between clients and Malcolm. Reverse proxies such as these often implement the [ACME](https://datatracker.ietf.org/doc/html/rfc8555) protocol for domain name authentication and can be used to request certificates from certificate authorities such as [Let's Encrypt](https://letsencrypt.org/how-it-works/). In this configuration, the reverse proxy will be encrypting the connections instead of Malcolm, so users will need to set the `NGINX_SSL` environment variable to `false` in [`nginx.env`](malcolm-config.md#MalcolmConfigEnvVars) (or set the **Require HTTPS Connections** setting in `./scripts/configure` to `No`). If you are setting `NGINX_SSL` to `false`, **make sure** users must understand precisely what they are doing, ensuring that external connections cannot reach ports over which Malcolm will be communicating without encryption, including verifying local firewall configuration. Also note: in some circumstances disabling SSL in NGINX while leaving SSL enabled in Arkime can result in a "Missing token" Arkime error. This is due to Arkime's Cross-Site Request Forgery mitigation cookie being passed to the browser with the "secure" flag enabled. 

## <a name="CommandLineConfig"></a>Settings files and scripted setup

The authentication settings are part of the [settings files](malcolm-config.md#CommandLineConfig) that `./scripts/configure` exports and imports, which is how authentication is set up from a script. (Earlier versions of `./scripts/auth_setup` took `--auth-noninteractive` and other `--auth-…` arguments; those have been replaced by settings files.)

Settings files are JSON or YAML. The authentication settings sit in the file's `configuration` section next to everything else (e.g., `authMode`, `authAdminUsername`, `authKeycloakUrl`, `opensearchPrimaryUsername`). Exporting a configuration is the easiest way to see their names. Some options control what a file covers and how it's protected:

* `--settings-scope all|auth|config` - export or import everything (`all`, the default), only the authentication settings (`auth`), or everything except them (`config`)
* `--settings-password-file <path>` - encrypt an exported file, or decrypt an imported one, with the password on the first line of this file (the `MALCOLM_SETTINGS_PASSWORD` environment variable can be used instead). Encryption requires the Python [cryptography](https://cryptography.io/) package. Without a password, an exported file that includes the authentication settings holds passwords and other secrets in plain text, and the installer warns about it.
* `--export-without-identity` - an encrypted export also includes this Malcolm's certificates, users and accounts (`nginx/certs/`, the log forwarder certificates in `logstash/certs/` and `filebeat/certs/`, `nginx/htpasswd`, `nginx/nginx_ldap.conf`, the OpenSearch account files, and the OpenSearch keystore), so importing it into another installation reproduces them; this option leaves them out

The administrator password and the email sender account aren't in an exported file's `configuration` section, because Malcolm doesn't keep them in a form that can be read back. The file's backup of the `.env` files (its `raw` section) does hold the administrator password's stored hash and Malcolm's internal passwords, so an export that includes the authentication settings should be encrypted or kept private; an encrypted export's identity files also carry the OpenSearch keystore. These can still be given in a file being imported, as can a top-level `regenerate` list naming certificates or passwords to replace during that import: `webcerts`, `fwcerts`, `localos`, `postgres`, `netbox`, `keycloakdb`, and `valkey`. A `regenerate` list is never exported, so importing an exported file again doesn't replace anything.

An imported file changes only the settings it includes; the rest keep their values from the existing configuration, so a file can hold just the settings to change. `./scripts/configure --auth` changes only the authentication settings of the existing configuration, like `./scripts/auth_setup`, and can be combined with `--non-interactive` and `--import-malcolm-config-file`:

```bash
# export the current authentication settings without modifying anything in ./config/
SETTINGS_FILE="$(mktemp --suffix=.json)"
./scripts/configure --dry-run --non-interactive --settings-scope auth --export-malcolm-config-file "${SETTINGS_FILE}"

# set the administrator account and ask for a new self-signed HTTPS certificate
jq '.configuration.authAdminUsername = "analyst"
    | .configuration.authAdminPassword = "correct horse battery staple"
    | .regenerate = ["webcerts"]' "${SETTINGS_FILE}" | sponge "${SETTINGS_FILE}"

# import them; whatever else is missing (certificates, internal passwords) is created as well
./scripts/configure --auth --non-interactive --settings-scope auth --import-malcolm-config-file "${SETTINGS_FILE}"

# clean up (the file holds the password in plain text)
rm -f "${SETTINGS_FILE}"
```

# <a name="LoggingOut"></a>Log Out of Malcolm

When using [Keycloak](#AuthKeycloak), Malcolm users can log out of Malcolm by navigating to the Keycloak user interface, opening the drop-down with their name or username in the upper-right corner of the page, and selecting **Sign out**.

For the other authentication methods which use HTTP basic authentication, users should exit their browser to log out of Malcom. On the next browser restart, Malcolm will prompt the user for credentials. Another way to log out of Malcolm is for a user to manually clear their browser's active sessions.
