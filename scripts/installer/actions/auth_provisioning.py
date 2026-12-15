#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Create the authentication files a configuration needs once the .env files are saved.

auth_setup used to do this: self-signed certificates, Malcolm's internal passwords, the local
OpenSearch account, and the LDAP configuration stub. Here each of those is a ProvisionStep that runs
after the configuration is written, in every mode that writes files (configure, install, and later
the auth-only mode), and only reports what it would do in a dry run.

A step runs when it applies to the configuration (profile, authentication method, NetBox mode, ...)
and what it produces is missing, or (for what's generated) when this run asks to regenerate it (the
one-shot authRegenerate* settings, or a settings file's "regenerate" list). Nothing that exists is
replaced otherwise. A step that fails is logged and the rest still run; start() reports anything
still missing before Malcolm starts.
"""

import os

from dataclasses import dataclass, field
from typing import Callable, Iterable, List, Optional, Tuple

from scripts.installer.configs.constants.configuration_item_keys import (
    KEY_CONFIG_ITEM_AUTH_ADMIN_PASSWORD,
    KEY_CONFIG_ITEM_AUTH_ADMIN_USERNAME,
    KEY_CONFIG_ITEM_AUTH_EMAIL_PASSWORD,
    KEY_CONFIG_ITEM_AUTH_EMAIL_SENDER,
    KEY_CONFIG_ITEM_AUTH_EMAIL_USERNAME,
    KEY_CONFIG_ITEM_AUTH_LDAP_SERVER_TYPE,
    KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS,
    KEY_CONFIG_ITEM_AUTH_MODE,
    KEY_CONFIG_ITEM_AUTH_REGENERATE,
    KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS,
    KEY_CONFIG_ITEM_MALCOLM_PROFILE,
    KEY_CONFIG_ITEM_NETBOX_MODE,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME,
    KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_MODE,
    KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_PASSWORD,
    KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_SSL_VERIFY,
    KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_USERNAME,
    KEY_CONFIG_ITEM_RUNTIME_BIN,
    KEY_CONFIG_ITEM_SECONDARY_DOCUMENT_STORE,
    REGENERATE_ITEM_KEYS_BY_TARGET,
)
from scripts.installer.core.dependencies import (
    ADMIN_ACCOUNT_AUTH_MODES,
    primary_opensearch_account_used,
    secondary_opensearch_account_used,
)
from scripts.installer.configs.constants.enums import NetboxMode, NginxAuthMode, SearchEngineMode
from scripts.installer.utils.logger_utils import InstallerLogger
from scripts.malcolm_auth import (
    admin_username,
    AuthPaths,
    ComposeContext,
    service_image_available,
    service_running,
    store_email_sender_credentials,
    existing_internal_secrets,
    clear_curlrc,
    generate_forwarder_certs,
    generate_internal_secrets,
    generate_local_opensearch_credentials,
    generate_web_certs,
    internal_secrets_unset,
    prepare_standalone_hedgehog,
    read_curlrc,
    rename_admin,
    set_admin_credentials,
    standalone_hedgehog_pending,
    write_curlrc,
    write_ldap_conf_template,
)
from scripts.malcolm_common import get_malcolm_dir
from scripts.malcolm_constants import PROFILE_HEDGEHOG, PROFILE_MALCOLM
from scripts.malcolm_utils import ParseCurlFile


class ProvisionStatus:
    CREATED = "created"
    PRESENT = "present"  # already there, left alone
    WOULD_CREATE = "would create"  # dry run
    FAILED = "failed"


@dataclass
class ProvisionResult:
    name: str
    status: str
    detail: str = ""
    # files and directories this step wrote (for ownership changes)
    paths: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class ProvisionStep:
    """One thing auth setup creates.

    applies(config) says whether the configuration uses it; missing(paths, config) whether it needs
    creating; run(paths, config) creates it and returns the paths it wrote.
    """

    key: str  # stable identifier (e.g., for regenerate requests)
    name: str  # for messages
    applies: Callable[[object], bool]
    missing: Callable[[AuthPaths, object], bool]
    run: Callable[[AuthPaths, object], List[str]]
    # for messages: "Created the ..." / "would create the ..."; steps that write what the user
    #   entered say "Saved" / "save"
    verb: Tuple[str, str] = ("Created", "create")
    # runs in the "containers" phase, once Malcolm's images are on this host; run() then also gets
    #   a ComposeContext (or None if there isn't one)
    needs_containers: bool = False

    @property
    def regenerate_item(self) -> Optional[str]:
        """The one-shot setting that asks to regenerate this step's output (None if it can't be)."""
        return REGENERATE_ITEM_KEYS_BY_TARGET.get(self.key)


# internal password kinds whose replacement breaks access to a populated database
_GUARDED_KINDS = ('postgres', 'netbox', 'keycloakdb')


def _regenerate_requested(step: ProvisionStep, config) -> bool:
    return bool(
        step.regenerate_item
        and config.get_value(KEY_CONFIG_ITEM_AUTH_REGENERATE)
        and config.get_value(step.regenerate_item)
    )


###################################################################################################
# conditions


def _profile(config) -> Optional[str]:
    return config.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE)


def _is_malcolm(config) -> bool:
    return _profile(config) == PROFILE_MALCOLM


def _auth_mode(config) -> Optional[str]:
    return config.get_value(KEY_CONFIG_ITEM_AUTH_MODE)


def _forwards_logs(config) -> bool:
    """Whether this sensor sends the logs it generates to a Malcolm (always true for Malcolm itself)."""
    return (not _is_hedgehog(config)) or bool(config.get_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS))


def _is_hedgehog(config) -> bool:
    return _profile(config) == PROFILE_HEDGEHOG


def _nonempty_file(path: str) -> bool:
    return os.path.isfile(path) and (os.path.getsize(path) > 0)


def _curlrc_has_user(path: str) -> bool:
    return os.path.isfile(path) and bool(ParseCurlFile(path).get('user'))


###################################################################################################
# actions


def _web_certs(paths: AuthPaths, config) -> List[str]:
    return [paths.nginx_certs_dir, *generate_web_certs(paths)]


def _forwarder_certs(paths: AuthPaths, config) -> List[str]:
    generate_forwarder_certs(paths)
    written = [paths.logstash_certs_dir, paths.filebeat_certs_dir]
    for certs_dir in (paths.logstash_certs_dir, paths.filebeat_certs_dir):
        written.extend(os.path.join(certs_dir, name) for name in sorted(os.listdir(certs_dir)))
    return written


def _standalone_hedgehog(paths: AuthPaths, config) -> List[str]:
    prepare_standalone_hedgehog(paths)
    certs_dir = paths.filebeat_certs_dir
    return [
        certs_dir,
        *(os.path.join(certs_dir, name) for name in sorted(os.listdir(certs_dir))),
        paths.opensearch_curlrc('primary'),
        paths.env_file('filebeat.env'),
        paths.env_file('opensearch.env'),
    ]


def _local_opensearch(paths: AuthPaths, config) -> List[str]:
    generate_local_opensearch_credentials(paths)
    return [paths.opensearch_curlrc('primary')]


def _ldap_conf(paths: AuthPaths, config) -> List[str]:
    write_ldap_conf_template(
        paths.ldap_conf,
        config.get_value(KEY_CONFIG_ITEM_AUTH_LDAP_SERVER_TYPE) or 'winldap',
        bool(config.get_value(KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS)),
    )
    return [paths.ldap_conf]


def _admin_username_given(config) -> bool:
    return _setting_given(config, KEY_CONFIG_ITEM_AUTH_ADMIN_USERNAME)


def _admin_username_setting(config, paths: Optional[AuthPaths] = None) -> str:
    """The administrator username to use. A username that's only the setting's default (e.g., from a
    settings file that doesn't name one) leaves an existing account's name as it is, rather than
    renaming the account to the default."""
    configured = config.get_value(KEY_CONFIG_ITEM_AUTH_ADMIN_USERNAME) or ''
    if (paths is not None) and not _admin_username_given(config):
        return admin_username(paths) or configured
    return configured


def _admin_password_setting(config) -> str:
    return config.get_value(KEY_CONFIG_ITEM_AUTH_ADMIN_PASSWORD) or ''


def _admin_account_pending(paths: AuthPaths, config) -> bool:
    # a new password, or a new username (which keeps the stored password)
    username = _admin_username_setting(config, paths)
    return bool(username) and (bool(_admin_password_setting(config)) or (username != admin_username(paths)))


def _admin_account(paths: AuthPaths, config) -> List[str]:
    username = _admin_username_setting(config, paths)
    if password := _admin_password_setting(config):
        set_admin_credentials(paths, username, password=password)
    else:
        rename_admin(paths, username)
    return [paths.htpasswd, paths.htadmin_metadata]


def _opensearch_account_settings(instance: str, config) -> Tuple[str, str, bool]:
    keys = {
        'primary': (
            KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME,
            KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD,
            KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY,
        ),
        'secondary': (
            KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_USERNAME,
            KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_PASSWORD,
            KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_SSL_VERIFY,
        ),
    }[instance]
    return (
        config.get_value(keys[0]) or '',
        config.get_value(keys[1]) or '',
        bool(config.get_value(keys[2])),
    )


def _setting_given(config, key: str) -> bool:
    """Whether a setting's value came from somewhere (a settings file, the existing files, the user)
    rather than being its default."""
    loaded_from = getattr(config, 'loaded_from', None)
    item = config.get_item(key) if hasattr(config, 'get_item') else None
    return bool((loaded_from and loaded_from(key)) or (item and item.is_modified))


def _opensearch_account_pending(instance: str):
    def pending(paths: AuthPaths, config) -> bool:
        username, password, ssl_verify = _opensearch_account_settings(instance, config)
        stored_username, stored_password, stored_ssl_verify = read_curlrc(paths.opensearch_curlrc(instance))
        if not username:
            # no account: a stored one is cleared only when the username was emptied (by the user, or
            #   a settings file that sets it blank), not just because nothing supplied one
            username_key = (
                KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME
                if instance == 'primary'
                else KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_USERNAME
            )
            return bool(stored_username) and _setting_given(config, username_key)
        return (username, password, ssl_verify) != (stored_username, stored_password, stored_ssl_verify)

    return pending


def _opensearch_account(instance: str):
    def run(paths: AuthPaths, config) -> List[str]:
        username, password, ssl_verify = _opensearch_account_settings(instance, config)
        curlrc = paths.opensearch_curlrc(instance)
        if username:
            write_curlrc(curlrc, username, password, ssl_verify=ssl_verify)
        else:
            clear_curlrc(curlrc)
        return [curlrc]

    return run


def _email_settings(config) -> Tuple[str, str, str]:
    return (
        config.get_value(KEY_CONFIG_ITEM_AUTH_EMAIL_SENDER) or '',
        config.get_value(KEY_CONFIG_ITEM_AUTH_EMAIL_USERNAME) or '',
        config.get_value(KEY_CONFIG_ITEM_AUTH_EMAIL_PASSWORD) or '',
    )


def _email_sender(paths: AuthPaths, config, compose_context: Optional[ComposeContext]) -> List[str]:
    sender, username, password = _email_settings(config)
    if compose_context is None:
        raise RuntimeError("the container runtime isn't available to run OpenSearch's keystore tool")
    if not service_image_available(compose_context, 'opensearch'):
        raise RuntimeError(
            "OpenSearch's image isn't on this host yet; once Malcolm's images are loaded, run "
            "./scripts/auth_setup to store the email account"
        )
    success, _ = store_email_sender_credentials(compose_context, sender, username, password)
    if not success:
        raise RuntimeError("OpenSearch's keystore didn't list the account afterward (see the messages above)")
    if service_running(compose_context, 'opensearch'):
        InstallerLogger.warning(
            "OpenSearch reads its keystore when it starts: restart Malcolm to use the new email sender account"
        )
    return []


def compose_context_for(
    malcolm_config,
    config_dir: str,
    compose_file: str,
    platform,
    malcolm_path: Optional[str] = None,
    debug: bool = False,
) -> Optional[ComposeContext]:
    """What the keystore tool needs to run in a container, from the configuration (None if the
    container runtime or its compose command isn't available)."""
    from scripts.installer.actions.shared import discover_compose_command
    from scripts.malcolm_common import YAMLDynamic

    runtime_bin = malcolm_config.get_value(KEY_CONFIG_ITEM_RUNTIME_BIN) or 'docker'
    try:
        compose_bin = discover_compose_command(runtime_bin, platform)
    except Exception:
        compose_bin = None
    if (not compose_bin) or (not os.path.isfile(compose_file)):
        return None
    compose_yaml = None
    if yaml_lib := YAMLDynamic():
        with open(compose_file, 'r') as f:
            compose_yaml = yaml_lib.YAML(typ='safe', pure=True).load(f)
    return ComposeContext(
        malcolm_path=malcolm_path or get_malcolm_dir(),
        config_dir=config_dir,
        compose_file=compose_file,
        compose_profile=_profile(malcolm_config) or PROFILE_MALCOLM,
        compose_bin=compose_bin,
        docker_bin=runtime_bin,
        compose_yaml=compose_yaml,
        debug=debug,
    )


def _internal_secrets(kind: str, env_files: Iterable[str]):
    def run(paths: AuthPaths, config) -> List[str]:
        generate_internal_secrets(paths, kind)
        return [paths.env_file(name) for name in env_files]

    return run


PROVISION_STEPS: Tuple[ProvisionStep, ...] = (
    ProvisionStep(
        key='admin',
        name='administrator account',
        applies=lambda config: _is_malcolm(config) and (_auth_mode(config) in ADMIN_ACCOUNT_AUTH_MODES),
        missing=_admin_account_pending,
        run=_admin_account,
        verb=("Saved", "save"),
    ),
    ProvisionStep(
        key='email',
        name='OpenSearch Alerting email sender account (OpenSearch keystore)',
        applies=lambda config: _is_malcolm(config)
        and (config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE) == SearchEngineMode.OPENSEARCH_LOCAL.value),
        missing=lambda paths, config: all(_email_settings(config)),
        run=_email_sender,
        verb=("Saved", "save"),
        needs_containers=True,
    ),
    ProvisionStep(
        key='remoteos-primary',
        name='primary OpenSearch/Elasticsearch account (.opensearch.primary.curlrc)',
        applies=lambda config: primary_opensearch_account_used(
            _profile(config),
            config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE),
            _forwards_logs(config),
        ),
        missing=_opensearch_account_pending('primary'),
        run=_opensearch_account('primary'),
        verb=("Saved", "save"),
    ),
    ProvisionStep(
        key='remoteos-secondary',
        name='secondary OpenSearch/Elasticsearch account (.opensearch.secondary.curlrc)',
        applies=lambda config: secondary_opensearch_account_used(
            _profile(config),
            config.get_value(KEY_CONFIG_ITEM_SECONDARY_DOCUMENT_STORE),
            config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_MODE),
        ),
        missing=_opensearch_account_pending('secondary'),
        run=_opensearch_account('secondary'),
        verb=("Saved", "save"),
    ),
    ProvisionStep(
        key='webcerts',
        name='self-signed HTTPS certificate',
        applies=_is_malcolm,
        missing=lambda paths, config: not os.path.isfile(os.path.join(paths.nginx_certs_dir, 'key.pem')),
        run=_web_certs,
    ),
    ProvisionStep(
        key='fwcerts',
        name='log forwarder certificates',
        applies=_is_malcolm,
        missing=lambda paths, config: not (
            os.path.isfile(os.path.join(paths.logstash_certs_dir, 'server.key'))
            and os.path.isfile(os.path.join(paths.filebeat_certs_dir, 'client.key'))
        ),
        run=_forwarder_certs,
    ),
    ProvisionStep(
        key='standalone',
        name='startup placeholders for a sensor that forwards nothing',
        applies=lambda config: _is_hedgehog(config) and (not _forwards_logs(config)),
        # the placeholders startup checks look for, and FILEBEAT_MAIN_LOGS and OPENSEARCH_URL (a full
        #   save writes those already; install.py --auth leaves OPENSEARCH_URL, a config setting, alone)
        missing=lambda paths, config: standalone_hedgehog_pending(paths),
        verb=("Prepared", "prepare"),
        run=_standalone_hedgehog,
    ),
    ProvisionStep(
        key='localos',
        name='local OpenSearch internal account',
        applies=lambda config: _is_malcolm(config)
        and (config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE) == SearchEngineMode.OPENSEARCH_LOCAL.value),
        missing=lambda paths, config: not _curlrc_has_user(paths.opensearch_curlrc('primary')),
        run=_local_opensearch,
    ),
    ProvisionStep(
        key='ldapconf',
        name='LDAP configuration stub (nginx/nginx_ldap.conf)',
        applies=lambda config: _is_malcolm(config) and (_auth_mode(config) == NginxAuthMode.LDAP.value),
        missing=lambda paths, config: not _nonempty_file(paths.ldap_conf),
        run=_ldap_conf,
    ),
    ProvisionStep(
        key='postgres',
        name='PostgreSQL superuser password',
        applies=_is_malcolm,
        missing=lambda paths, config: internal_secrets_unset(paths, 'postgres'),
        run=_internal_secrets('postgres', ('postgres.env',)),
    ),
    ProvisionStep(
        key='netbox',
        name='NetBox internal passwords',
        applies=lambda config: _is_malcolm(config)
        and (config.get_value(KEY_CONFIG_ITEM_NETBOX_MODE) == NetboxMode.LOCAL.value),
        missing=lambda paths, config: internal_secrets_unset(paths, 'netbox'),
        run=_internal_secrets('netbox', ('postgres.env', 'netbox-secret.env')),
    ),
    ProvisionStep(
        key='keycloakdb',
        name="embedded Keycloak's database password",
        applies=lambda config: _is_malcolm(config) and (_auth_mode(config) == NginxAuthMode.KEYCLOAK.value),
        missing=lambda paths, config: internal_secrets_unset(paths, 'keycloakdb'),
        run=_internal_secrets('keycloakdb', ('postgres.env',)),
    ),
    ProvisionStep(
        key='valkey',
        name='Valkey password',
        applies=lambda config: True,
        missing=lambda paths, config: internal_secrets_unset(paths, 'valkey'),
        run=_internal_secrets('valkey', ('valkey.env',)),
    ),
)


###################################################################################################


def _chown(paths: Iterable[str], owner: Tuple[int, int]) -> None:
    uid, gid = (int(x) for x in owner)
    for path in paths:
        try:
            if os.path.lexists(path):
                os.chown(path, uid, gid, follow_symlinks=False)
        except Exception as e:
            InstallerLogger.warning(f"Could not change ownership of {path}: {e}")


def provision_auth_files(
    malcolm_config,
    config_dir: str,
    malcolm_path: Optional[str] = None,
    dry_run: bool = False,
    owner: Optional[Tuple[int, int]] = None,
    steps: Iterable[ProvisionStep] = PROVISION_STEPS,
    phase: str = 'files',
    compose_context=None,
) -> List[ProvisionResult]:
    """Create the authentication files the configuration needs and doesn't have yet.

    Args:
        malcolm_config: the configuration just saved
        config_dir: the directory its .env files were saved to
        malcolm_path: the Malcolm directory holding nginx/, logstash/, ... (default: this one)
        dry_run: only report what would be created
        owner: (uid, gid) to give the files written outside config_dir (when running as root);
               the caller sets the ownership of config_dir itself
        phase: 'files' for the steps that only write files (run when the configuration is saved), or
               'containers' for those that run a tool in one of Malcolm's containers (run once its
               images are on this host: right after saving for --configure, after installing otherwise)
        compose_context: for the 'containers' phase, how to run Malcolm's containers (or a function
                         returning that, called only if a step has work to do)

    Returns:
        A ProvisionResult for each step that applies to the configuration.
    """
    paths = AuthPaths(malcolm_path=malcolm_path or get_malcolm_dir(), config_dir=config_dir)
    results: List[ProvisionResult] = []

    for step in steps:
        if step.needs_containers != (phase == 'containers'):
            continue
        verb = step.verb
        try:
            if not step.applies(malcolm_config):
                continue
            regenerate = _regenerate_requested(step, malcolm_config)
            if not step.missing(paths, malcolm_config):
                if not regenerate:
                    results.append(ProvisionResult(step.name, ProvisionStatus.PRESENT))
                    continue
                verb = ("Regenerated", "regenerate")
                if (step.key in _GUARDED_KINDS) and (existing := existing_internal_secrets(paths, step.key)):
                    InstallerLogger.warning(
                        f"Replacing the {step.name} ({', '.join(existing)}) as requested: a {step.key} "
                        "database that already has data can't be reached with the new ones until it's wiped"
                    )
        except Exception as e:
            results.append(ProvisionResult(step.name, ProvisionStatus.FAILED, f"couldn't check: {e}"))
            InstallerLogger.error(f"Could not check the {step.name}: {e}")
            continue

        if dry_run:
            results.append(ProvisionResult(step.name, ProvisionStatus.WOULD_CREATE))
            InstallerLogger.info(f"Dry run: would {verb[1]} the {step.name}")
            continue

        try:
            if step.needs_containers:
                # built on first use, so a run with nothing for the containers doesn't probe the runtime
                if callable(compose_context):
                    compose_context = compose_context()
                written = step.run(paths, malcolm_config, compose_context) or []
            else:
                written = step.run(paths, malcolm_config) or []
            real_config_dir = os.path.realpath(config_dir)
            outside_config = [p for p in written if os.path.dirname(os.path.realpath(p)) != real_config_dir]
            if owner:
                _chown(outside_config, owner)
            results.append(ProvisionResult(step.name, ProvisionStatus.CREATED, paths=written))
            InstallerLogger.info(f"{verb[0]} the {step.name}")
        except Exception as e:
            results.append(ProvisionResult(step.name, ProvisionStatus.FAILED, str(e)))
            InstallerLogger.error(f"Could not {verb[1]} the {step.name}: {e}")

    if failed := [r.name for r in results if r.status == ProvisionStatus.FAILED]:
        InstallerLogger.warning(
            f"Some authentication files could not be created ({', '.join(failed)}). "
            "Malcolm will report what is still missing when it starts."
        )
    return results
