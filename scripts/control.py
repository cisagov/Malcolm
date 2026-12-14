#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

import sys

sys.dont_write_bytecode = True

import argparse
import datetime
import errno
import fileinput
import getpass
import glob
import gzip
import logging
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import tarfile
import tempfile
import time

# Add the project root directory to the Python path
script_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.abspath(os.path.join(script_dir, ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from malcolm_constants import (
    CONTAINER_RUNTIME_KEY,
    PROFILE_HEDGEHOG,
    PROFILE_KEY,
    PROFILE_MALCOLM,
    PLATFORM_WINDOWS,
    SERVICE_PORT_HEDGEHOG_PROFILE_ARKIME_VIEWER,
    SERVICE_PORT_HEDGEHOG_PROFILE_EXTRACTED_FILES,
    COMPOSE_MALCOLM_EXTENSION,
    COMPOSE_MALCOLM_EXTENSION_HEDGEHOG,
    COMPOSE_MALCOLM_EXTENSION_HEDGEHOG_REACHBACK_REQUEST_ACL,
    COMPOSE_MALCOLM_EXTENSION_AUX_FW,
    COMPOSE_MALCOLM_EXTENSION_AUX_FW_AIDE,
    COMPOSE_MALCOLM_EXTENSION_AUX_FW_AUDITLOG,
    COMPOSE_MALCOLM_EXTENSION_AUX_FW_CPU,
    COMPOSE_MALCOLM_EXTENSION_AUX_FW_DF,
    COMPOSE_MALCOLM_EXTENSION_AUX_FW_DISK,
    COMPOSE_MALCOLM_EXTENSION_AUX_FW_KMSG,
    COMPOSE_MALCOLM_EXTENSION_AUX_FW_MEM,
    COMPOSE_MALCOLM_EXTENSION_AUX_FW_NETWORK,
    COMPOSE_MALCOLM_EXTENSION_AUX_FW_SYSTEMD,
    COMPOSE_MALCOLM_EXTENSION_AUX_FW_THERMAL,
    COMPOSE_MALCOLM_EXTENSION_PRUNE,
    COMPOSE_MALCOLM_EXTENSION_PRUNE_PCAP,
    COMPOSE_MALCOLM_EXTENSION_PRUNE_LOGS,
)

from malcolm_common import (
    AskForPassword,
    AskForString,
    AskForStrings,
    BoundPath,
    ChooseOne,
    ClearScreen,
    DialogCanceledException,
    DisplayMessage,
    DisplayProgramBox,
    DotEnvDynamic,
    EnvValue,
    GetExposedPorts,
    GetMalcolmPath,
    GetUidGidFromEnv,
    IsDockerComposeFile,
    LocalPathForContainerBindMount,
    MainDialog,
    MalcolmAuthFilesExist,
    MalcolmTmpPath,
    posInt,
    ProcessLogLine,
    ScriptPath,
    test_http_connection,
    UpdateEnvFiles,
    UserInputDefaultsBehavior,
    YAMLDynamic,
    YesOrNo,
    SYSTEM_INFO,
)

from malcolm_utils import (
    CountUntilException,
    bool_to_str,
    deep_get,
    EscapeAnsi,
    flatten,
    get_iterable,
    get_primary_ip,
    get_verbosity_env_var_count,
    LoadStrIfJson,
    log_level_is_debug,
    ParseCurlFile,
    pushd,
    RemoveEmptyFolders,
    rmtree_except,
    run_process,
    same_file_or_dir,
    secure_secret_env_file,
    set_logging,
    str2bool,
    touch,
    which,
)

from scripts.malcolm_auth import (
    AuthPaths,
    ComposeContext,
    clear_curlrc,
    existing_internal_secrets,
    find_tx_rx_script,
    generate_forwarder_certs,
    generate_internal_secrets,
    generate_local_opensearch_credentials,
    generate_transfer_client_certs,
    generate_web_certs,
    keystore_op,
    PASSWORD_MAX_LEN,
    PASSWORD_MIN_LEN,
    prepare_standalone_hedgehog,
    remove_received_client_certs,
    service_running,
    set_admin_credentials,
    store_email_sender_credentials,
    USERNAME_MAX_LEN,
    USERNAME_MIN_LEN,
    valid_admin_password,
    valid_admin_username,
    valid_netbox_token,
    valid_opensearch_username,
    write_curlrc,
    write_ldap_conf_template,
)

from collections import defaultdict, namedtuple
from subprocess import PIPE, STDOUT, DEVNULL, Popen, TimeoutExpired
from urllib.parse import urlparse

try:
    from contextlib import nullcontext
except ImportError:

    class nullcontext(object):
        def __init__(self, enter_result=None):
            self.enter_result = enter_result

        def __enter__(self):
            return self.enter_result

        def __exit__(self, *args):
            pass


###################################################################################################
ScriptName = os.path.basename(__file__)

pyPlatform = platform.system()

args = None
dockerBin = None
# dockerComposeBin might be e.g., ('docker', 'compose'), ('podman', 'compose'), or 'docker-compose', etc.
#   it will be flattened in run_process
dockerComposeBin = None
dockerComposeYaml = None
opensslBin = None
shuttingDown = [False]
yamlImported = None
dotenvImported = None
MaxAskForValueCount = 100
TrueOrFalseNoQuote = lambda x: 'true' if x else 'false'

###################################################################################################
try:
    from colorama import init as ColoramaInit, Fore, Back, Style

    ColoramaInit()
    coloramaImported = True
except Exception:
    coloramaImported = False


###################################################################################################
# handle sigint/sigterm and set a global shutdown variable
def shutdown_handler(signum, frame):
    global shuttingDown
    shuttingDown[0] = True


###################################################################################################
def checkEnvFilesAndValues():
    global args
    global dockerComposeBin
    global dotenvImported
    global yamlImported

    # if a specific config/*.env file doesn't exist, use the *.env.example files as defaults
    if os.path.isdir(examplesConfigDir := os.path.join(GetMalcolmPath(), 'config')):

        # process renames, copies, removes, etc. from env-var-actions.yml
        envVarActionsYaml = None
        envVarActionsFile = os.path.join(examplesConfigDir, 'env-var-actions.yml')
        if os.path.isfile(envVarActionsFile):
            with open(envVarActionsFile, 'r') as f:
                envVarActionsYaml = yamlImported.YAML(typ='safe', pure=True).load(f)
            if envVarActionsYaml and isinstance(envVarActionsYaml, dict):

                # renamed_environment_variable_files renames .env files from their old to new names
                if 'renamed_environment_variable_files' in envVarActionsYaml:
                    for destEnv, sourceEnv in envVarActionsYaml['renamed_environment_variable_files'].items():
                        destEnvFileName = os.path.join(args.configDir, destEnv.replace('_', '-') + '.env')
                        sourceEnvFileName = os.path.join(
                            args.configDir, next(iter(get_iterable(sourceEnv))).replace('_', '-') + '.env'
                        )
                        if os.path.isfile(sourceEnvFileName):
                            if not os.path.isfile(destEnvFileName):
                                shutil.move(sourceEnvFileName, destEnvFileName)
                                logging.info(
                                    f"Renamed {os.path.basename(sourceEnvFileName)} to {os.path.basename(destEnvFileName)}"
                                )
                            else:
                                logging.info(
                                    f"{os.path.basename(destEnvFileName)} does not exist, ignoring rename from {os.path.basename(sourceEnvFileName)}"
                                )
                        else:
                            logging.info(
                                f"{os.path.basename(sourceEnvFileName)} does not exist, ignoring rename to {os.path.basename(destEnvFileName)}"
                            )

                # copied_environment_variables contains values that used to be in one environment variable file
                #   but are now in another. This section only does the creation, not the removal (which should
                #   also be reflected in removed_environment_variables). This is non-destructive, meaning
                #   values already existing in the destination aren't overwritten.
                if 'copied_environment_variables' in envVarActionsYaml:
                    # top level in this hash represents the destination .env file
                    for destEnv, sourceEnvs in envVarActionsYaml['copied_environment_variables'].items():
                        # if the destination .env file already exists, read its current values
                        # if not, create it from .example if possible first
                        destEnvFileName = os.path.join(args.configDir, destEnv.replace('_', '-') + '.env')
                        if not os.path.isfile(destEnvFileName):
                            envExampleFile = os.path.join(
                                examplesConfigDir, os.path.basename(destEnvFileName) + '.example'
                            )
                            if os.path.isfile(envExampleFile):
                                logging.info(f"Creating {destEnvFileName} from {os.path.basename(envExampleFile)}")
                                shutil.copyfile(envExampleFile, destEnvFileName)
                        destVars = (
                            dotenvImported.dotenv_values(destEnvFileName) if os.path.isfile(destEnvFileName) else dict()
                        )
                        # next level in this hash represents the source .env file
                        for sourceEnv, keys in sourceEnvs.items():
                            # read the source .env file's values
                            sourceEnvFileName = os.path.join(
                                args.configDir, next(iter(get_iterable(sourceEnv))).replace('_', '-') + '.env'
                            )
                            if not os.path.isfile(sourceEnvFileName):
                                sourceEnvFileName = os.path.join(
                                    examplesConfigDir,
                                    next(iter(get_iterable(sourceEnv))).replace('_', '-') + '.env.example',
                                )
                            if os.path.isfile(sourceEnvFileName):
                                sourceVars = dotenvImported.dotenv_values(sourceEnvFileName)
                                # open the destination file for writing new values
                                destEnvValues = []
                                for destKey, sourceKey in keys.items():
                                    sourceVarName = None
                                    # in the yml, the variable could be defined like this:
                                    #
                                    # destfile:
                                    #   sourcefile:
                                    #     destvarname:
                                    #       sourcevarname
                                    #
                                    # in which case the value of sourcefile.sourcevarname is added as
                                    #   destfile.destvarname
                                    #
                                    # another option is this:
                                    #
                                    # destfile:
                                    #   sourcefile:
                                    #     destvarname:
                                    #       sourcevarname:
                                    #         "true": disabled
                                    #         "false": local
                                    #
                                    # when this is the case (sourcevarname is a hash), the value of
                                    #   sourcefile.sourcefilename is looked up in this hash, and
                                    #   if it exists, that value is added as destfile.destfilename
                                    if (
                                        (
                                            (isinstance(sourceKey, str) and (sourceVarName := sourceKey))
                                            or (
                                                isinstance(sourceKey, dict)
                                                and (len(sourceKey) == 1)
                                                and (sourceVarName := next(iter(sourceKey)))
                                            )
                                        )
                                        # if a key exists in the source, but is either not in the dest, or IS in the
                                        # dest but it has value map, it needs to be written
                                        and ((destKey not in destVars) or isinstance(sourceKey, dict))
                                        and sourceVarName in sourceVars
                                    ):
                                        if isinstance(sourceKey, str):
                                            logging.info(
                                                f"Creating {os.path.basename(destEnvFileName)}:{destKey} from {os.path.basename(sourceEnvFileName)}:{sourceVarName} ({type(sourceKey).__name__})"
                                            )
                                            destEnvValues.append(
                                                EnvValue(
                                                    True,
                                                    destEnvFileName,
                                                    destKey,
                                                    sourceVars[sourceVarName],
                                                )
                                            )

                                        elif isinstance(sourceKey, dict) and (
                                            (
                                                destVal := {
                                                    str(k): str(v) for k, v in sourceKey[sourceVarName].items()
                                                }.get(str(sourceVars[sourceVarName]), None)
                                            )
                                            is not None
                                        ):
                                            logging.info(
                                                f"Creating {os.path.basename(destEnvFileName)}:{destKey} from {os.path.basename(sourceEnvFileName)}:{sourceVarName} ({type(sourceKey).__name__})"
                                            )
                                            destEnvValues.append(
                                                EnvValue(
                                                    True,
                                                    destEnvFileName,
                                                    destKey,
                                                    destVal,
                                                )
                                            )
                                if destEnvValues:
                                    UpdateEnvFiles(destEnvValues)

                # removed_environment_variables contains values that used to be in an environment variable file, but no longer belong there
                if 'removed_environment_variables' in envVarActionsYaml:
                    keyPattern = re.compile(r'^\s*([A-Za-z0-9_]+)\s*=')
                    # top level in this hash represents the .env file to modify
                    for envFile, keys in envVarActionsYaml['removed_environment_variables'].items():
                        envFileName = os.path.join(args.configDir, envFile.replace('_', '-') + '.env')
                        if os.path.isfile(envFileName):
                            # read the keys and filter out the ones to be removed
                            with open(envFileName, 'r') as f:
                                allLines = [x.strip() for x in f.readlines()]
                            filteredLines = [
                                line
                                for line in allLines
                                if (not keyPattern.match(line)) or (keyPattern.match(line).group(1) not in keys)
                            ]
                            # if changes were made, update the .env file
                            if allLines != filteredLines:
                                # if all that remains are comments or blank lines, just delete the .env file
                                remainingLines = [x for x in filteredLines if (len(x) > 0) and (not x.startswith('#'))]
                                if remainingLines:
                                    # write the remaining unfiltered lines to the .env file
                                    logging.info(f"Removing {keys} from {os.path.basename(envFileName)}")
                                    with open(envFileName, 'w') as f:
                                        f.write("\n".join(filteredLines))
                                else:
                                    # nothing left, no reason to save this .env file
                                    logging.info(f"Removing {keys}, deleting {os.path.basename(envFileName)}")
                                    os.unlink(envFileName)

        # creating missing .env file from .env.example file
        for envExampleFile in sorted(glob.glob(os.path.join(examplesConfigDir, '*.env.example'))):
            envFile = os.path.join(args.configDir, os.path.basename(envExampleFile[: -len('.example')]))
            if not os.path.isfile(envFile):
                logging.info(f"Creating {envFile} from {os.path.basename(envExampleFile)}")
                shutil.copyfile(envExampleFile, envFile)

        # now, example the .env and .env.example file for individual values, and create any that are
        # in the .example file but missing in the .env file
        for envFile in sorted(glob.glob(os.path.join(args.configDir, '*.env'))):
            envExampleFile = os.path.join(examplesConfigDir, os.path.basename(envFile) + '.example')
            if os.path.isfile(envExampleFile):
                envValues = dotenvImported.dotenv_values(envFile)
                exampleValues = dotenvImported.dotenv_values(envExampleFile)
                missingVars = list(set(exampleValues.keys()).difference(set(envValues.keys())))
                if missingVars:
                    logging.warning(
                        f"Missing {missingVars} in {os.path.basename(envFile)} from {os.path.basename(envExampleFile)}"
                    )
                    with open(envFile, "a") as envFileHandle:
                        print('', file=envFileHandle)
                        print('', file=envFileHandle)
                        print(
                            f'# missing variables created from {os.path.basename(envExampleFile)} at {str(datetime.datetime.now())}',
                            file=envFileHandle,
                        )
                        for missingVar in missingVars:
                            print(f"{missingVar}={exampleValues[missingVar]}", file=envFileHandle)

        # .env files holding secrets are readable and writable only by their owner
        for envFile in sorted(glob.glob(os.path.join(args.configDir, '*.env'))):
            try:
                if secure_secret_env_file(envFile):
                    logging.info(f"Restricted {os.path.basename(envFile)} to owner read/write")
            except OSError as e:
                logging.warning(f"Unable to restrict {os.path.basename(envFile)} to owner read/write: {e}")

        # files or directories that need to be relocated, only if:
        #   - Malcolm is not running
        #   - the source exists
        #   - the destination does not exist
        if envVarActionsYaml and isinstance(envVarActionsYaml, dict) and ('relocated_files' in envVarActionsYaml):
            osEnv = os.environ.copy()
            if not args.noTmpDirOverride:
                osEnv['TMPDIR'] = MalcolmTmpPath
            err, out = run_process(
                [
                    dockerComposeBin,
                    '--profile',
                    args.composeProfile,
                    '-f',
                    args.composeFile,
                    'ps',
                    '--services',
                    '--status=running',
                ],
                env=osEnv,
                stderr=False,
                debug=log_level_is_debug(args.verbose),
            )
            out[:] = [x for x in out if x]
            if (err == 0) and (len(out) == 0):
                for src, dst in envVarActionsYaml['relocated_files'].items():
                    srcPath = os.path.join(GetMalcolmPath(), src)
                    dstPath = os.path.join(GetMalcolmPath(), next(iter(get_iterable(dst))))
                    if os.path.exists(dstPath) or (not os.path.exists(srcPath)):
                        logging.info(f'Either "{dst}" already exists or "{src}" does not, ignoring in relocated_files')
                    else:
                        try:
                            shutil.move(srcPath, dstPath)
                            logging.info(f'Relocated "{src}" to "{dst}"')
                        except Exception as e:
                            logging.error(f'Error relocating "{src}" to "{dst}": {e}')


###################################################################################################
# The Arkime wise service stores all information in  .ini file.
# This function creates the .ini file if it does not exist.
# This files is based off of th wise.ini.example file.
#
def checkWiseFile():
    arkimePath = "./arkime/etc"
    wiseFile = os.path.join(arkimePath, 'wise.ini')
    wiseExampleFile = os.path.join(arkimePath, 'wise.ini.example')
    if not os.path.isfile(wiseFile):
        logging.info(f"Creating {wiseFile} from {os.path.basename(wiseExampleFile)}")
        shutil.copyfile(wiseExampleFile, wiseFile)


def getNginxAuthMethod():
    global args
    global dotenvImported

    authCommonEnvFile = os.path.join(args.configDir, 'auth-common.env')
    if args.authMode:
        nginxAuthMode = str(args.authMode).lower()
    else:
        nginxAuthMode = 'unknown'
        if os.path.isfile(authCommonEnvFile):
            nginxAuthMode = str(
                dotenvImported.dotenv_values(authCommonEnvFile).get('NGINX_AUTH_MODE', nginxAuthMode)
            ).lower()

    return nginxAuthMode


def malcolm_iso_services_op(start):
    global args
    global dockerComposeYaml
    global dotenvImported

    ext_service_map = {
        COMPOSE_MALCOLM_EXTENSION_AUX_FW: {
            COMPOSE_MALCOLM_EXTENSION_AUX_FW_AIDE: ['aide-malcolm.service'],
            COMPOSE_MALCOLM_EXTENSION_AUX_FW_AUDITLOG: ['auditlog-malcolm.service'],
            COMPOSE_MALCOLM_EXTENSION_AUX_FW_CPU: ['cpu-malcolm.service'],
            COMPOSE_MALCOLM_EXTENSION_AUX_FW_DF: ['df-malcolm.service'],
            COMPOSE_MALCOLM_EXTENSION_AUX_FW_DISK: ['disk-malcolm.service'],
            COMPOSE_MALCOLM_EXTENSION_AUX_FW_KMSG: ['kmsg-malcolm.service'],
            COMPOSE_MALCOLM_EXTENSION_AUX_FW_MEM: ['mem-malcolm.service', 'memp-malcolm.service'],
            COMPOSE_MALCOLM_EXTENSION_AUX_FW_NETWORK: ['network-malcolm.service'],
            COMPOSE_MALCOLM_EXTENSION_AUX_FW_SYSTEMD: ['systemd-malcolm.service'],
            COMPOSE_MALCOLM_EXTENSION_AUX_FW_THERMAL: ['thermal-malcolm.service'],
        },
        COMPOSE_MALCOLM_EXTENSION_PRUNE: {
            COMPOSE_MALCOLM_EXTENSION_PRUNE_PCAP: ['prune-pcap.service'],
            COMPOSE_MALCOLM_EXTENSION_PRUNE_LOGS: ['prune-suricata.service', 'prune-zeek.service'],
        },
    }

    service_base_path = Path.home() / ".config" / "systemd" / "user"

    # for the auxiliary forwarders, we need to know where we're forwarding this data too,
    #   it should be the same as LOGSTASH_HOST albeit with :5045 instead of :5044
    service_tcp_output_pattern = re.compile(r"-o\s+tcp://\S+")
    filebeatDest = None
    logstashEnvFile = os.path.join(args.configDir, 'beats-common.env')
    if os.path.isfile(logstashEnvFile):
        logstashDestSuffix = ':5044'
        filebeatDestSuffix = ':5045'
        logstashEnvs = dotenvImported.dotenv_values(logstashEnvFile)
        if (
            (logstashDest := logstashEnvs.get('LOGSTASH_HOST', ''))
            and (logstashDest != f'logstash{logstashDestSuffix}')
            and logstashDest.endswith(logstashDestSuffix)
        ):
            filebeatDest = logstashDest[: -len(logstashDestSuffix)] + filebeatDestSuffix

    # start/stop services
    for service_type, service_map in ext_service_map.items():
        if (
            SYSTEM_INFO["malcolm_iso_install"]
            and dockerComposeYaml
            and (service_settings := deep_get(dockerComposeYaml, [COMPOSE_MALCOLM_EXTENSION, service_type], {}))
            and isinstance(service_settings, dict)
        ):
            # if this is a forwarder service and  we've got a destination, edit the .service file accordingly and daemon-reload
            if (service_type == COMPOSE_MALCOLM_EXTENSION_AUX_FW) and start and filebeatDest:
                for sysctl_service in (s for services in service_map.values() for s in services):
                    service_path = service_base_path / sysctl_service
                    service_text_updated = service_tcp_output_pattern.sub(
                        f"-o tcp://{filebeatDest}", service_path.read_text()
                    )
                    service_path.write_text(service_text_updated)
                err, out = run_process(['systemctl', '--user', 'daemon-reload'], debug=log_level_is_debug(args.verbose))
                if err != 0:
                    logging.error(f"systemctl --user daemon-reload failed: {out}")

            for service_key, enabled in service_settings.items():
                if isinstance(service_key, str) and isinstance(enabled, bool):

                    # enable and start each service
                    for sysctl_service in service_map.get(service_key, []):
                        err, out = run_process(
                            [
                                'systemctl',
                                '--user',
                                'enable' if (enabled and start) else 'disable',
                                '--now',
                                sysctl_service,
                            ],
                            debug=log_level_is_debug(args.verbose),
                        )
                        if err == 0:
                            logging.info(
                                f"{'Started and enabled' if (enabled and start) else 'Stopped and disabled'} {sysctl_service}"
                            )
                        else:
                            logging.error(
                                f"{'Starting and enabling' if (enabled and start) else 'Stopping and disabling'} {sysctl_service} failed: {out}"
                            )


###################################################################################################
# what malcolm_auth.keystore_op needs to know about this deployment
def composeContext():
    global args
    global dockerBin
    global dockerComposeBin
    global dockerComposeYaml

    return ComposeContext(
        malcolm_path=GetMalcolmPath(),
        config_dir=args.configDir,
        compose_file=args.composeFile,
        compose_profile=args.composeProfile,
        compose_bin=dockerComposeBin,
        docker_bin=dockerBin,
        compose_yaml=dockerComposeYaml,
        tmp_dir=None if args.noTmpDirOverride else MalcolmTmpPath,
        debug=log_level_is_debug(args.verbose),
    )


###################################################################################################
def status():
    global args
    global dockerComposeBin

    # docker-compose use local temporary path
    osEnv = os.environ.copy()
    if not args.noTmpDirOverride:
        osEnv['TMPDIR'] = MalcolmTmpPath

    cmd = [dockerComposeBin, '--profile', args.composeProfile, '-f', args.composeFile, 'ps']
    if args.service is not None:
        cmd.append(args.service)

    err, out = run_process(
        cmd,
        env=osEnv,
        debug=log_level_is_debug(args.verbose),
    )
    if err == 0:
        print("\n".join(out))
    else:
        logging.warning("Failed to display Malcolm status\n")
        logging.warning("\n".join(out))


###################################################################################################
def printURLs():
    print(f"\nMalcolm services can be accessed at https://{get_primary_ip()}/")
    print("------------------------------------------------------------------------------")


###################################################################################################
def netboxBackup(backupFileName=None):
    global args
    global dockerComposeBin

    backupMediaFileName = None
    uidGidDict = GetUidGidFromEnv(args.configDir)

    if args.composeProfile == PROFILE_MALCOLM:
        # docker-compose use local temporary path
        osEnv = os.environ.copy()
        if not args.noTmpDirOverride:
            osEnv['TMPDIR'] = MalcolmTmpPath

        dockerCmd = [
            dockerComposeBin,
            '--profile',
            args.composeProfile,
            '-f',
            args.composeFile,
            'exec',
            # disable pseudo-TTY allocation
            '-T',
            # execute as UID:GID in docker-compose.yml file
            '-u',
            f'{uidGidDict["PUID"]}:{uidGidDict["PGID"]}',
            'netbox',
            '/usr/local/bin/netbox-backup.sh',
        ]

        err, results = run_process(
            dockerCmd, env=osEnv, debug=log_level_is_debug(args.verbose), stdout=True, stderr=False
        )
        if (err != 0) or (len(results) == 0):
            raise Exception('Error creating NetBox configuration database backup')

        if (backupFileName is None) or (len(backupFileName) == 0):
            backupFileName = f"malcolm_netbox_backup_{time.strftime('%Y%m%d-%H%M%S')}.gz"

        with gzip.GzipFile(backupFileName, "wb") as f:
            f.write(bytes('\n'.join(results), 'utf-8'))

        backupFileParts = os.path.splitext(backupFileName)
        backupMediaFileName = backupFileParts[0] + ".media.tar.gz"
        with tarfile.open(backupMediaFileName, 'w:gz') as t:
            t.add(os.path.join(os.path.join(GetMalcolmPath(), 'netbox'), 'media'), arcname='.')
    else:
        raise Exception(f'{sys._getframe().f_code.co_name} does not support profile {args.composeProfile}')

    return backupFileName, backupMediaFileName


###################################################################################################
def netboxRestore(backupFileName=None):
    global args
    global dockerComposeBin

    if backupFileName and os.path.isfile(backupFileName):
        uidGidDict = GetUidGidFromEnv(args.configDir)

        if args.composeProfile == PROFILE_MALCOLM:
            # docker-compose use local temporary path
            osEnv = os.environ.copy()
            if not args.noTmpDirOverride:
                osEnv['TMPDIR'] = MalcolmTmpPath

            dockerCmdBase = [
                dockerComposeBin,
                '--profile',
                args.composeProfile,
                '-f',
                args.composeFile,
                'exec',
                # disable pseudo-TTY allocation
                '-T',
                # execute as UID:GID in docker-compose.yml file
                '-u',
                f'{uidGidDict["PUID"]}:{uidGidDict["PGID"]}',
                # run in the netbox container
                'netbox',
            ]

            # get remote temporary directory for restore
            dockerCmd = dockerCmdBase + ['mktemp', '-d', '-t', 'restore.XXXXXXXXXX']
            err, results = run_process(dockerCmd, env=osEnv, debug=log_level_is_debug(args.verbose))
            if (err == 0) and results:
                tmpRestoreDir = results[0]
            else:
                tmpRestoreDir = '/tmp'

            try:
                # copy database backup and media backup to remote temporary directory
                for tmpFile in [
                    x
                    for x in [backupFileName, os.path.splitext(backupFileName)[0] + ".media.tar.gz"]
                    if os.path.isfile(x)
                ]:
                    dockerCmd = dockerCmdBase + ['tee', os.path.join(tmpRestoreDir, os.path.basename(tmpFile))]
                    with open(tmpFile, 'rb') as f:
                        err, results = run_process(
                            dockerCmd,
                            env=osEnv,
                            debug=log_level_is_debug(args.verbose),
                            stdout=False,
                            stderr=True,
                            stdin=f.read(),
                        )
                    if err != 0:
                        raise Exception(
                            f'Error {err} copying backed-up NetBox file {os.path.basename(tmpFile)} to {tmpRestoreDir}: {results}'
                        )

                # perform the restore inside the container
                dockerCmd = dockerCmdBase + [
                    '/opt/netbox/venv/bin/python',
                    '/usr/local/bin/netbox_init.py',
                    '--preload-backup',
                    os.path.join(tmpRestoreDir, os.path.basename(backupFileName)),
                ]
                err, results = run_process(dockerCmd, env=osEnv, debug=log_level_is_debug(args.verbose))
                if err != 0:
                    raise Exception(
                        f'Error {err} restoring NetBox database {os.path.basename(backupFileName)}: {results}'
                    )

            finally:
                # cleanup the remote directory
                if tmpRestoreDir != '/tmp':
                    dockerCmd = dockerCmdBase + ['rm', '-rf', tmpRestoreDir]
                else:
                    dockerCmd = dockerCmdBase + [
                        'bash',
                        '-c',
                        f"rm -f {tmpRestoreDir}/{os.path.splitext(backupFileName)[0]}*",
                    ]
                run_process(dockerCmd, env=osEnv, debug=log_level_is_debug(args.verbose))
        else:
            raise Exception(f'{sys._getframe().f_code.co_name} does not support profile {args.composeProfile}')


###################################################################################################
def netboxFetchPluginRequirements():
    global args
    global dockerBin
    global dockerComposeYaml

    if args.composeProfile != PROFILE_MALCOLM:
        raise Exception(f'{sys._getframe().f_code.co_name} does not support profile {args.composeProfile}')

    # find the local directory bind-mounted to the custom plugins path in the netbox container, and the
    #   image that container runs, from the compose file so local customizations are respected
    containerPluginsPath = '/opt/netbox-custom-plugins'
    localPluginsPath = LocalPathForContainerBindMount(
        'netbox',
        dockerComposeYaml,
        containerPluginsPath,
        GetMalcolmPath(),
    )
    if not (localPluginsPath and os.path.isdir(localPluginsPath)):
        raise Exception(
            f'Unable to identify the local directory bind-mounted to {containerPluginsPath} '
            f'for netbox in {args.composeFile}'
        )
    localPluginsPath = os.path.realpath(localPluginsPath)
    netboxImage = deep_get(dockerComposeYaml, ['services', 'netbox', 'image'])
    if not netboxImage:
        raise Exception(f'Unable to identify docker image for netbox in {args.composeFile}')
    os.makedirs(os.path.join(localPluginsPath, 'requirements'), exist_ok=True)

    uidGidDict = GetUidGidFromEnv(args.configDir)

    # the container needs to reach a package index, so pass along proxy and index settings from this
    #   environment (--env with no value passes the variable's current value through). Other PIP_*
    #   variables are left out on purpose, as some (e.g., PIP_CONFIG_FILE, PIP_CACHE_DIR) are host paths.
    proxyVars = ('http_proxy', 'https_proxy', 'no_proxy', 'all_proxy')
    pipVars = ('PIP_INDEX_URL', 'PIP_EXTRA_INDEX_URL', 'PIP_TRUSTED_HOST', 'PIP_PROXY', 'PIP_TIMEOUT', 'PIP_RETRIES')
    passThroughEnvVars = sorted(key for key in os.environ if (key.lower() in proxyVars) or (key in pipVars))

    # compose use local temporary path
    osEnv = os.environ.copy()
    if not args.noTmpDirOverride:
        osEnv['TMPDIR'] = MalcolmTmpPath

    # run fetch_plugin_requirements.py from the netbox image in a temporary container, with the custom
    #   plugins directory mounted read-write so wheels can be saved into its requirements subdirectory
    dockerCmd = [
        dockerBin,
        'run',
        # remove the container when complete
        '--rm',
        # if using podman, use --userns keep-id
        ['--userns', 'keep-id'] if dockerBin.startswith('podman') else '',
        '--entrypoint',
        '/opt/netbox/venv/bin/python',
        # execute as UID:GID in docker-compose.yml file, with somewhere writable for pip's cache
        '-u',
        f'{uidGidDict["PUID"]}:{uidGidDict["PGID"]}',
        '--env',
        'HOME=/tmp',
        [['--env', key] for key in passThroughEnvVars],
        '-v',
        f'{localPluginsPath}:{containerPluginsPath}:rw',
        netboxImage,
        '/usr/local/bin/fetch_plugin_requirements.py',
        '--plugins',
        containerPluginsPath,
        '--verbose' if log_level_is_debug(args.verbose) else '',
    ]
    dockerCmd = [x for x in flatten(dockerCmd) if x]

    logging.info(f"Fetching NetBox plugin requirements for {localPluginsPath} using {netboxImage}")
    err, results = run_process(dockerCmd, env=osEnv, debug=log_level_is_debug(args.verbose))
    for line in [x for x in results if x]:
        print(line)
    if err != 0:
        raise Exception(f'Error fetching NetBox plugin requirements (exit code {err})')


###################################################################################################
def logs():
    global args
    global dockerBin
    global dockerComposeBin
    global shuttingDown

    finishedStartingRegEx = re.compile(r'.+Pipelines\s+running\s+\{.*non_running_pipelines:\s*\[\]\}')

    osEnv = os.environ.copy()
    # use local temporary path
    if not args.noTmpDirOverride:
        osEnv['TMPDIR'] = MalcolmTmpPath

    cmd = []

    # increase COMPOSE_HTTP_TIMEOUT to be ridiculously large so docker-compose never times out the TTY doing debug output
    osEnv['COMPOSE_HTTP_TIMEOUT'] = '100000000'

    cmd = [dockerComposeBin, '--profile', args.composeProfile, '-f', args.composeFile, 'ps']
    if args.service is not None:
        cmd.append(args.service)
    err, out = run_process(
        cmd,
        env=osEnv,
        debug=log_level_is_debug(args.verbose),
    )
    print("\n".join(out))

    cmd = [
        dockerComposeBin,
        '--profile',
        args.composeProfile,
        '-f',
        args.composeFile,
        'logs',
        '--tail',
        str(args.logLineCount) if args.logLineCount else 'all',
        '-f',
    ]
    if args.service is not None:
        cmd.append(args.service)

    if cmd:
        process = Popen(
            list(flatten(cmd)),
            env=osEnv,
            stdout=PIPE,
            stderr=None if log_level_is_debug(args.verbose) else DEVNULL,
        )
        while not shuttingDown[0]:
            output = process.stdout.readline()
            if not output:
                if process.poll() is not None:
                    break
                else:
                    time.sleep(0.5)

            elif output := ProcessLogLine(output, debug=log_level_is_debug(args.verbose)):
                print(output)

            if (
                output
                and (args.cmdStart or args.cmdRestart)
                and (not args.cmdLogs)
                and finishedStartingRegEx.match(output)
            ):
                shuttingDown[0] = True
                process.terminate()
                try:
                    process.wait(timeout=5.0)
                except TimeoutExpired:
                    process.kill()

                print("\nStarted Malcolm\n")
                printURLs()

        process.poll()


###################################################################################################
def stop(wipe=False):
    global args
    global dockerBin
    global dockerComposeBin
    global dockerComposeYaml

    # docker-compose use local temporary path
    osEnv = os.environ.copy()
    if not args.noTmpDirOverride:
        osEnv['TMPDIR'] = MalcolmTmpPath

    if args.service is not None:
        # stopping a single (or multiple services)
        err, out = run_process(
            [dockerComposeBin, '--profile', args.composeProfile, '-f', args.composeFile, 'stop'] + args.service,
            env=osEnv,
            debug=log_level_is_debug(args.verbose),
        )
        if err == 0:
            logging.info(f"Stopped Malcolm's {args.service} services\n")
            err, out = run_process(
                [dockerComposeBin, '--profile', args.composeProfile, '-f', args.composeFile, 'rm', '--force']
                + args.service,
                env=osEnv,
                debug=log_level_is_debug(args.verbose),
            )
            if err == 0:
                logging.info(f"Removed Malcolm's {args.service} services\n")
            else:
                logging.critical(f"Malcolm's {args.service} services failed to remove\n")
                logging.critical("\n".join(out))
                exit(err)
        else:
            logging.critical(f"Malcolm's {args.service} services failed to stop\n")
            logging.critical("\n".join(out))
            exit(err)

    else:
        # stopping malcolm
        # if stop.sh is being called with wipe.sh (after the docker-compose file)
        # then also remove named and anonymous volumes (not external volumes, of course)
        err, out = run_process(
            [dockerComposeBin, '--profile', args.composeProfile, '-f', args.composeFile, 'down', '--volumes'][
                : 7 if wipe else -1
            ],
            env=osEnv,
            debug=log_level_is_debug(args.verbose),
        )
        if err == 0:
            logging.info("Stopped Malcolm\n")
        else:
            logging.critical("Malcolm failed to stop\n")
            logging.critical("\n".join(out))
            exit(err)

        # stop auxiliary forwarders (fluent bit)
        malcolm_iso_services_op(start=False)

        if wipe:
            # there is some overlap here among some of these containers, but it doesn't matter
            boundPathsToWipe = (
                BoundPath("filebeat", "/zeek", True, None, None),
                BoundPath("filescan", "/filescan/data/logs", True, None, ["."]),
                BoundPath("opensearch", "/usr/share/opensearch/data", True, ["nodes"], None),
                BoundPath("pcap-monitor", "/pcap", True, ["arkime-live", "processed", "upload"], None),
                BoundPath("valkey", "/data", True, None, None),
                BoundPath("suricata", "/var/log/suricata", True, None, ["."]),
                BoundPath(
                    "upload",
                    "/var/www/upload/server/php/chroot/files",
                    True,
                    [os.path.join('tmp', 'spool'), "variants"],
                    None,
                ),
                BoundPath("zeek", "/zeek/extract_files", True, None, None),
                BoundPath("zeek", "/zeek/upload", True, None, None),
                BoundPath("zeek-live", "/zeek/live", True, ["spool"], None),
                BoundPath(
                    "filebeat",
                    "/zeek",
                    False,
                    ["processed", "current", "live"],
                    ["processed", "current", "live"],
                ),
            )
            for boundPath in boundPathsToWipe:
                localPath = LocalPathForContainerBindMount(
                    boundPath.service,
                    dockerComposeYaml,
                    boundPath.target,
                    GetMalcolmPath(),
                )
                if localPath and os.path.isdir(localPath):
                    # delete files
                    if boundPath.files:
                        logging.info(f'Walking "{localPath}" for file deletion')
                        for root, dirnames, filenames in os.walk(localPath, topdown=True, onerror=None):
                            for file in filenames:
                                fileSpec = os.path.join(root, file)
                                if (os.path.isfile(fileSpec) or os.path.islink(fileSpec)) and (
                                    not file.startswith('.git')
                                ):
                                    try:
                                        os.remove(fileSpec)
                                    except Exception:
                                        pass
                    # delete whole directories
                    if boundPath.relative_dirs:
                        for relDir in get_iterable(boundPath.relative_dirs):
                            tmpPath = os.path.join(localPath, relDir)
                            if os.path.isdir(tmpPath):
                                logging.info(f'Performing rmtree_except on "{tmpPath}"')
                                rmtree_except(tmpPath, exclude_patterns=['.gitignore'], ignore_errors=True)
                    # cleanup empty directories
                    if boundPath.clean_empty_dirs:
                        for cleanDir in get_iterable(boundPath.clean_empty_dirs):
                            tmpPath = os.path.join(localPath, cleanDir)
                            if os.path.isdir(tmpPath):
                                logging.info(f'Performing RemoveEmptyFolders on "{tmpPath}"')
                                RemoveEmptyFolders(tmpPath, removeRoot=False)

            # wipe interrupted old zeek intel files as a one-off
            if (
                localPath := LocalPathForContainerBindMount(
                    "zeek",
                    dockerComposeYaml,
                    "/usr/local/zeek/share/zeek/site/intel",
                    GetMalcolmPath(),
                )
            ) and os.path.isdir(localPath):
                for f in Path(localPath).glob("*.zeek." + "?" * 16):
                    if f.is_file():
                        try:
                            f.unlink()
                        except:
                            pass

            logging.info("Malcolm has been stopped and its data cleared\n")


###################################################################################################
def start():
    global args
    global dockerBin
    global dockerComposeBin
    global dockerComposeYaml
    global dotenvImported

    if args.service is None:
        touch(os.path.join(GetMalcolmPath(), '.opensearch.primary.curlrc'))
        touch(os.path.join(GetMalcolmPath(), '.opensearch.secondary.curlrc'))
        touch(os.path.join(GetMalcolmPath(), os.path.join('htadmin', 'metadata')))
        touch(os.path.join(GetMalcolmPath(), os.path.join('nginx', 'htpasswd')))
        touch(os.path.join(GetMalcolmPath(), os.path.join('nginx', 'nginx_ldap.conf')))

        # make sure the auth files exist. if we are in an interactive shell and we're
        # missing any of the auth files, prompt to create them now
        missingAuthFiles = MalcolmAuthFilesExist(
            configDir=args.configDir, run_profile=args.composeProfile, auth_method=getNginxAuthMethod()
        )
        if sys.__stdin__.isatty() and missingAuthFiles:
            try:
                authSetup()
            except DialogCanceledException:
                pass
            missingAuthFiles = MalcolmAuthFilesExist(
                configDir=args.configDir, run_profile=args.composeProfile, auth_method=getNginxAuthMethod()
            )

        # still missing? sorry charlie
        if missingAuthFiles:
            malcolmPathPrefix = GetMalcolmPath() + os.sep
            missingAuthFileList = ", ".join(
                p[len(malcolmPathPrefix) :] if p.startswith(malcolmPathPrefix) else p for p in missingAuthFiles
            )
            missingAuthMessage = (
                "Files relating to authentication and/or secrets are missing: "
                f"{missingAuthFileList}; please run ./scripts/auth_setup to generate them"
            )
            DisplayMessage(missingAuthMessage)
            raise Exception(missingAuthMessage)

        # if the OpenSearch keystore doesn't exist exist, create empty ones
        if (args.composeProfile == PROFILE_MALCOLM) and (
            not os.path.isfile(os.path.join(GetMalcolmPath(), os.path.join('opensearch', 'opensearch.keystore')))
        ):
            keystore_op(composeContext(), 'opensearch', True, 'create')

        # make sure permissions are set correctly for the worker processes
        for authFile in [
            os.path.join(GetMalcolmPath(), os.path.join('nginx', 'htpasswd')),
            os.path.join(GetMalcolmPath(), os.path.join('htadmin', 'metadata')),
        ]:
            if os.path.isfile(authFile):
                # chmod 640 authFile
                os.chmod(authFile, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)
        for authFile in [
            os.path.join(GetMalcolmPath(), os.path.join('nginx', 'nginx_ldap.conf')),
            os.path.join(GetMalcolmPath(), '.opensearch.primary.curlrc'),
            os.path.join(GetMalcolmPath(), '.opensearch.secondary.curlrc'),
        ]:
            if os.path.isfile(authFile):
                # chmod 600 authFile
                os.chmod(authFile, stat.S_IRUSR | stat.S_IWUSR)
        with pushd(args.configDir):
            for envFile in glob.glob("*.env"):
                # chmod 600 envFile
                os.chmod(envFile, stat.S_IRUSR | stat.S_IWUSR)

        # touch the zeek intel file and zeek custom file
        touch(os.path.join(GetMalcolmPath(), os.path.join('zeek', os.path.join('intel', '__load__.zeek'))))
        touch(os.path.join(GetMalcolmPath(), os.path.join('zeek', os.path.join('custom', '__load__.zeek'))))

        # clean up any leftover intel update locks
        shutil.rmtree(
            os.path.join(GetMalcolmPath(), os.path.join('zeek', os.path.join('intel', 'lock'))), ignore_errors=True
        )

    if args.service is None:
        # make sure some directories exist before we start
        boundPathsToCreate = (
            BoundPath("filescan", "/filescan/data/logs", False, None, None),
            BoundPath("filescan", "/filescan/data/files", False, None, None),
            BoundPath("nginx-proxy", "/var/local/ca-trust", False, None, None),
            BoundPath("netbox", "/opt/netbox/netbox/media", False, None, None),
            BoundPath("postgres", "/var/lib/postgresql/data", False, None, None),
            BoundPath("valkey", "/data", False, None, None),
            BoundPath("opensearch", "/usr/share/opensearch/data", False, ["nodes"], None),
            BoundPath("opensearch", "/opt/opensearch/backup", False, None, None),
            BoundPath("pcap-monitor", "/pcap", False, ["arkime-live", "processed", "upload"], None),
            BoundPath("suricata", "/var/log/suricata", False, ["live"], None),
            BoundPath(
                "upload",
                "/var/www/upload/server/php/chroot/files",
                False,
                [os.path.join('tmp', 'spool'), "variants"],
                None,
            ),
            BoundPath("zeek", "/zeek/extract_files", False, ["filescan"], None),
            BoundPath("zeek", "/zeek/upload", False, None, None),
            BoundPath("zeek", "/usr/local/zeek/share/zeek/site/custom", False, None, None),
            BoundPath(
                "zeek", "/usr/local/zeek/share/zeek/site/intel", False, ["Google", "Mandiant", "MISP", "STIX"], None
            ),
            BoundPath("zeek-live", "/zeek/live", False, ["spool"], None),
            BoundPath("filebeat", "/zeek", False, ["processed", "current", "live", "extract_files", "upload"], None),
        )
        for boundPath in boundPathsToCreate:
            localPath = LocalPathForContainerBindMount(
                boundPath.service,
                dockerComposeYaml,
                boundPath.target,
                GetMalcolmPath(),
            )
            if localPath:
                try:
                    logging.info(f'Ensuring "{localPath}" exists')
                    os.makedirs(localPath)
                except OSError as exc:
                    if (exc.errno == errno.EEXIST) and os.path.isdir(localPath):
                        pass
                    else:
                        raise
                if boundPath.relative_dirs:
                    for relDir in get_iterable(boundPath.relative_dirs):
                        tmpPath = os.path.join(localPath, relDir)
                        try:
                            logging.info(f'Ensuring "{tmpPath}" exists')
                            os.makedirs(tmpPath)
                        except OSError as exc:
                            if (exc.errno == errno.EEXIST) and os.path.isdir(tmpPath):
                                pass
                            else:
                                raise

    ###################################
    # steps that are *specific* for a Malcolm ISO install
    if SYSTEM_INFO["malcolm_iso_install"] and dockerComposeYaml:

        # if we can control the UFW firewall clear it now
        ufw_manager_cmd = 'ufw_manager.sh'
        if not which(ufw_manager_cmd):
            if os.path.isfile(os.path.join('/usr/local/bin/', ufw_manager_cmd)):
                ufw_manager_cmd = os.path.join('/usr/local/bin/', ufw_manager_cmd)
            else:
                ufw_manager_cmd = None

        if ufw_manager_cmd:
            ufw_manager_cmd = ["sudo", ufw_manager_cmd]

            # clear out the firewall
            err, out = run_process([ufw_manager_cmd, '-a', 'reset'], debug=log_level_is_debug(args.verbose))
            if err == 0:
                logging.info('Reset the UFW firewall')
            else:
                logging.error(f"Resetting UFW firewall failed: {out}")

            # open ports in the docker-compose.yml that are exposed (e.g., 0.0.0.0),
            # with the exception of those controlled by ACL (arkime and extracted file reachback)
            for port in GetExposedPorts(
                dockerComposeYaml,
                exclude_ports={
                    str(SERVICE_PORT_HEDGEHOG_PROFILE_ARKIME_VIEWER),
                    str(SERVICE_PORT_HEDGEHOG_PROFILE_EXTRACTED_FILES),
                },
            ):
                err, out = run_process(
                    [ufw_manager_cmd, '-a', 'allow', str(port)], debug=log_level_is_debug(args.verbose)
                )
                if err == 0:
                    logging.info(f'Allowing port {port} through the UFW firewall')
                else:
                    logging.error(f"Setting UFW 'allow {port}' failed: {out}")

            # open the reachback ports for the IPs in the ACL
            if reachback_request_acl_list := deep_get(
                dockerComposeYaml,
                [
                    COMPOSE_MALCOLM_EXTENSION,
                    COMPOSE_MALCOLM_EXTENSION_HEDGEHOG,
                    COMPOSE_MALCOLM_EXTENSION_HEDGEHOG_REACHBACK_REQUEST_ACL,
                ],
                [],
            ):
                for ip in reachback_request_acl_list:
                    for port in [
                        SERVICE_PORT_HEDGEHOG_PROFILE_ARKIME_VIEWER,
                        SERVICE_PORT_HEDGEHOG_PROFILE_EXTRACTED_FILES,
                    ]:
                        err, out = run_process(
                            [ufw_manager_cmd, '-a', 'allow', 'from', ip, 'to', 'any', 'port', port],
                            debug=log_level_is_debug(args.verbose),
                        )
                        if err == 0:
                            logging.info(f'Allowing port {port} from {ip} through the UFW firewall')
                        else:
                            logging.error(f"Setting UFW 'allow from {ip}' failed: {out}")

        # start/stop auxiliary forwarders (fluent bit)
        malcolm_iso_services_op(start=True)

    # increase COMPOSE_HTTP_TIMEOUT to be ridiculously large so docker-compose never times out the TTY doing debug output
    osEnv = os.environ.copy()
    osEnv['COMPOSE_HTTP_TIMEOUT'] = '100000000'
    # docker-compose use local temporary path
    if not args.noTmpDirOverride:
        osEnv['TMPDIR'] = MalcolmTmpPath

    # start docker
    cmd = [
        dockerComposeBin,
        '--profile',
        args.composeProfile,
        '-f',
        args.composeFile,
        'up',
        '--detach',
    ]
    if args.service is not None:
        cmd.append(['--no-deps', args.service])

    print("\nStarting Malcolm\n")
    err, out = run_process(
        cmd,
        env=osEnv,
        debug=log_level_is_debug(args.verbose),
    )
    if err != 0:
        logging.critical("Malcolm failed to start\n")
        logging.critical("\n".join(out))
        exit(err)


###################################################################################################
def authSetup():
    global args
    global opensslBin
    global dotenvImported

    authPaths = AuthPaths(malcolm_path=GetMalcolmPath(), config_dir=args.configDir)
    keygenTmpDir = MalcolmTmpPath if os.path.isdir(str(MalcolmTmpPath)) else None
    keygenDebug = log_level_is_debug(args.verbose)

    txRxScript = find_tx_rx_script(GetMalcolmPath(), platform_name=pyPlatform)

    if args.authStandaloneHedgehog and (args.composeProfile != PROFILE_HEDGEHOG):
        logging.warning(f'--auth-standalone-hedgehog ignored for run profile "{args.composeProfile}"')

    netboxCommonEnvFile = os.path.join(args.configDir, 'netbox-common.env')
    authCommonEnvFile = os.path.join(args.configDir, 'auth-common.env')
    nginxEnvFile = os.path.join(args.configDir, 'nginx.env')
    openSearchEnvFile = os.path.join(args.configDir, 'opensearch.env')
    nginxAuthMode = getNginxAuthMethod()

    netboxMode = ''
    if os.path.isfile(netboxCommonEnvFile):
        netboxMode = str(dotenvImported.dotenv_values(netboxCommonEnvFile).get('NETBOX_MODE', '')).lower()
    osPrimaryMode = ''
    osSecondaryMode = ''
    osPrimaryUrl = ''
    osSecondaryUrl = ''
    if os.path.isfile(openSearchEnvFile):
        openSearchEnvs = dotenvImported.dotenv_values(openSearchEnvFile)
        osPrimaryMode = str(openSearchEnvs.get('OPENSEARCH_PRIMARY', '')).lower()
        osSecondaryMode = str(openSearchEnvs.get('OPENSEARCH_SECONDARY', '')).lower()
        osPrimaryUrl = str(openSearchEnvs.get('OPENSEARCH_URL', '')).lower()
        osSecondaryUrl = str(openSearchEnvs.get('OPENSEARCH_SECONDARY_URL', '')).lower()

    # don't make them go through every thing every time, give them a choice instead
    # 0 - key
    # 1 - description
    # 2 - preselected choice
    # 3 - option default (yes/no) for if they're doing "all""
    # 4 - perform automatically if the listed files don't exist (auto first-time generation)
    authConfigChoices = [
        x
        for x in [
            (
                'all',
                "Configure all authentication-related settings",
                True,
                True,
                [],
            ),
            (
                'method' if (args.composeProfile == PROFILE_MALCOLM) else None,
                f"Select authentication method (currently \"{nginxAuthMode}\")",
                False,
                (not args.cmdAuthSetupNonInteractive) or bool(args.authMode),
                [],
            ),
            (
                'admin' if (args.composeProfile == PROFILE_MALCOLM) else None,
                "Store administrator username/password for basic HTTP authentication",
                False,
                (not args.cmdAuthSetupNonInteractive)
                or (bool(args.authUserName) and bool(args.authPasswordOpenssl) and bool(args.authPasswordHtpasswd)),
                [],
            ),
            (
                'webcerts' if (args.composeProfile == PROFILE_MALCOLM) else None,
                "(Re)generate self-signed certificates for HTTPS access",
                False,
                not args.cmdAuthSetupNonInteractive
                or (
                    args.authGenWebCerts
                    or not os.path.isfile(os.path.join(authPaths.nginx_certs_dir, 'key.pem'))
                ),
                [os.path.join(authPaths.nginx_certs_dir, 'key.pem')],
            ),
            (
                'fwcerts' if (args.composeProfile == PROFILE_MALCOLM) else None,
                "(Re)generate self-signed certificates for a remote log forwarder",
                False,
                not args.cmdAuthSetupNonInteractive
                or (
                    args.authGenFwCerts
                    or not os.path.isfile(os.path.join(authPaths.logstash_certs_dir, 'server.key'))
                    or not os.path.isfile(os.path.join(authPaths.filebeat_certs_dir, 'client.key'))
                ),
                [
                    os.path.join(authPaths.logstash_certs_dir, 'server.key'),
                    os.path.join(authPaths.filebeat_certs_dir, 'client.key'),
                ],
            ),
            (
                (
                    'keycloak'
                    if ((args.composeProfile == PROFILE_MALCOLM) and nginxAuthMode.startswith('keycloak'))
                    else None
                ),
                "Configure Keycloak",
                False,
                bool(
                    nginxAuthMode.startswith('keycloak')
                    or args.authKeycloakRealm
                    or args.authKeycloakRedirectUri
                    or args.authKeycloakUrl
                    or args.authKeycloakClientId
                    or args.authKeycloakClientSecret
                    or args.authKeycloakBootstrapUser
                    or args.authKeycloakBootstrapPassword
                    or args.authRequireGroup
                    or args.authRequireRole
                ),
                [],
            ),
            (
                'rbac' if ((args.composeProfile == PROFILE_MALCOLM) and nginxAuthMode.startswith('keycloak')) else None,
                "Configure Role-Based Access Control",
                False,
                bool(nginxAuthMode.startswith('keycloak') or args.authRbacEnabled),
                [],
            ),
            (
                (
                    'remoteos'
                    if (
                        (args.composeProfile != PROFILE_MALCOLM)
                        or any('-remote' in x for x in [osPrimaryMode, osSecondaryMode])
                    )
                    else None
                ),
                f"Store username/password for {'primary or secondary ' if (args.composeProfile == PROFILE_MALCOLM) else ''}OpenSearch/Elasticsearch instance",
                False,
                False,
                [],
            ),
            (
                (
                    'localos'
                    if ((args.composeProfile == PROFILE_MALCOLM) and (osPrimaryMode == 'opensearch-local'))
                    else None
                ),
                "(Re)generate internal passwords for local primary OpenSearch instance",
                False,
                (not args.cmdAuthSetupNonInteractive) or args.authGenOpensearchCreds,
                [authPaths.opensearch_curlrc('primary')],
            ),
            (
                'email' if (args.composeProfile == PROFILE_MALCOLM) else None,
                "Store username/password for OpenSearch Alerting email sender account",
                False,
                False,
                [],
            ),
            (
                'netbox' if ((args.composeProfile == PROFILE_MALCOLM) and (netboxMode == 'local')) else None,
                "(Re)generate internal passwords for NetBox",
                False,
                (not args.cmdAuthSetupNonInteractive) or args.authGenNetBoxPasswords,
                [],
            ),
            (
                (
                    'netbox-remote-token'
                    if ((args.composeProfile == PROFILE_MALCOLM) and (netboxMode == 'remote'))
                    else None
                ),
                "Store API token for remote NetBox instance",
                False,
                (not args.cmdAuthSetupNonInteractive) or (bool(args.authNetBoxRemoteToken)),
                [],
            ),
            (
                'keycloakdb' if ((args.composeProfile == PROFILE_MALCOLM) and (nginxAuthMode == 'keycloak')) else None,
                "(Re)generate internal passwords for Keycloak's PostgreSQL database",
                False,
                (not args.cmdAuthSetupNonInteractive) or args.authGenKeycloakDbPassword,
                [],
            ),
            (
                'postgres' if (args.composeProfile == PROFILE_MALCOLM) else None,
                "(Re)generate internal superuser passwords for PostgreSQL",
                False,
                (not args.cmdAuthSetupNonInteractive) or args.authGenPostgresPassword,
                [],
            ),
            (
                'valkey',
                "(Re)generate internal passwords for Valkey",
                False,
                (not args.cmdAuthSetupNonInteractive) or args.authGenValkeyPassword,
                [],
            ),
            (
                'arkime',
                "Store viewer password hash secret and WISE web config code for Arkime",
                False,
                (not args.cmdAuthSetupNonInteractive) or bool(args.authArkimePassword) or bool(args.authArkimeWisePin),
                [],
            ),
            (
                f"{'tx' if (args.composeProfile == PROFILE_MALCOLM) else 'rx'}fwcerts" if txRxScript else None,
                (
                    "Transfer self-signed client certificates to a remote log forwarder"
                    if (args.composeProfile == PROFILE_MALCOLM)
                    else "Receive client certificates from Malcolm"
                ),
                False,
                False,
                [],
            ),
            (
                'standalone' if (args.composeProfile == PROFILE_HEDGEHOG) else None,
                "Prepare startup files for standalone Hedgehog",
                False,
                bool(args.authStandaloneHedgehog),
                [],
            ),
        ]
        if x[0]
    ]

    authConfigChoice = (
        ChooseOne(
            'Configure Authentication',
            choices=[x[:-2] for x in authConfigChoices],
        )
        if not args.cmdAuthSetupNonInteractive
        else 'all'
    )
    noninteractiveBehavior = (
        UserInputDefaultsBehavior.DefaultsPrompt
        | UserInputDefaultsBehavior.DefaultsAccept
        | UserInputDefaultsBehavior.DefaultsNonInteractive
    )
    defaultBehavior = (
        UserInputDefaultsBehavior.DefaultsPrompt if not args.cmdAuthSetupNonInteractive else noninteractiveBehavior
    )
    authMethodChanged = False
    receiveClientCerts = False

    try:
        for authItem in authConfigChoices[1:]:
            if (authItem[0] == 'standalone') and (
                receiveClientCerts
                or (
                    (authConfigChoice == 'all')
                    and (not args.cmdAuthSetupNonInteractive)
                    and (not args.authStandaloneHedgehog)
                )
            ):
                # standalone is only part of "all" when requested with --auth-standalone-hedgehog;
                # otherwise it must be selected from the menu on its own
                continue
            if (
                (authConfigChoice == 'all')
                and YesOrNo(
                    f'{authItem[1]}?',
                    default=authItem[3],
                    defaultBehavior=(
                        noninteractiveBehavior
                        if (authItem[4] and (not all([os.path.isfile(x) for x in authItem[4]])))
                        else defaultBehavior
                    ),
                )
            ) or ((authConfigChoice != 'all') and (authConfigChoice == authItem[0])):

                if authItem[0] == 'method':

                    authMethodChoices = (
                        (
                            'basic',
                            "Use basic HTTP authentication",
                            (not nginxAuthMode) or (nginxAuthMode.lower() == 'basic'),
                        ),
                        (
                            'ldap',
                            "Use Lightweight Directory Access Protocol (LDAP) for authentication",
                            (nginxAuthMode.lower() == 'ldap'),
                        ),
                        (
                            'keycloak',
                            "Use embedded Keycloak for authentication",
                            (nginxAuthMode.lower() == 'keycloak'),
                        ),
                        (
                            'keycloak_remote',
                            "Use remote Keycloak for authentication",
                            (nginxAuthMode.lower() == 'keycloak_remote'),
                        ),
                        (
                            'no_authentication',
                            "Disable authentication",
                            (nginxAuthMode.lower() == 'no_authentication'),
                        ),
                    )
                    newNginxAuthMode = None if (args.composeProfile == PROFILE_MALCOLM) else 'basic'
                    loopBreaker = CountUntilException(MaxAskForValueCount, 'Invalid authentication method')
                    while (
                        (not args.cmdAuthSetupNonInteractive)
                        and (newNginxAuthMode not in list([x[0] for x in authMethodChoices]))
                        and loopBreaker.increment()
                    ):
                        newNginxAuthMode = ChooseOne(
                            'Select authentication method',
                            choices=authMethodChoices,
                        ).lower()
                    if newNginxAuthMode:
                        authMethodChanged = nginxAuthMode != newNginxAuthMode
                        nginxAuthMode = newNginxAuthMode

                    ldapStartTLS = False
                    if nginxAuthMode == 'ldap':
                        ldapStartTLS = YesOrNo(
                            'Use StartTLS (rather than LDAPS) for LDAP connection security?',
                            default=args.ldapStartTLS,
                            defaultBehavior=defaultBehavior,
                        )

                        ldapConfFile = authPaths.ldap_conf
                        if (
                            (not os.path.isfile(ldapConfFile))
                            or (os.path.getsize(ldapConfFile) == 0)
                            or YesOrNo(
                                'nginx_ldap.conf already exists, overwrite with fresh template?',
                                default=False,
                                defaultBehavior=defaultBehavior,
                            )
                        ):
                            ldapServerTypeDefault = args.ldapServerType if args.ldapServerType else 'winldap'
                            if not args.cmdAuthSetupNonInteractive:
                                allowedLdapModes = ('winldap', 'openldap')
                                ldapServerType = None
                                loopBreaker = CountUntilException(
                                    MaxAskForValueCount, 'Invalid LDAP server compatibility type'
                                )
                                while ldapServerType not in allowedLdapModes and loopBreaker.increment():
                                    ldapServerType = ChooseOne(
                                        'Select LDAP server compatibility type',
                                        choices=[(x, '', x == ldapServerTypeDefault) for x in allowedLdapModes],
                                    )
                            else:
                                ldapServerType = ldapServerTypeDefault

                            # stub out default LDAP stuff (they'll have to edit it by hand later)
                            write_ldap_conf_template(ldapConfFile, ldapServerType, ldapStartTLS)

                    # write env files
                    with pushd(args.configDir):
                        UpdateEnvFiles(
                            [
                                EnvValue(
                                    True,
                                    authCommonEnvFile,
                                    'NGINX_AUTH_MODE',
                                    nginxAuthMode,
                                ),
                                EnvValue(
                                    True,
                                    nginxEnvFile,
                                    'NGINX_LDAP_TLS_STUNNEL',
                                    TrueOrFalseNoQuote((nginxAuthMode == 'ldap') and ldapStartTLS),
                                ),
                            ],
                            stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH,
                        )

                    if authMethodChanged and (authConfigChoice == 'all'):
                        DisplayMessage(
                            f'Authentication method has changed! Please re-run auth_setup for new options.',
                            defaultBehavior=defaultBehavior,
                        )
                        break

                elif authItem[0] == 'admin':
                    # prompt username and password
                    password = None
                    passwordConfirm = None

                    loopBreaker = CountUntilException(MaxAskForValueCount, 'Invalid administrator username')
                    while loopBreaker.increment():
                        username = AskForString(
                            f"Administrator username (between {USERNAME_MIN_LEN} and {USERNAME_MAX_LEN} characters; alphanumeric, _, -, and . allowed)",
                            default=args.authUserName,
                            defaultBehavior=defaultBehavior,
                        )
                        if valid_admin_username(username):
                            break

                    loopBreaker = CountUntilException(MaxAskForValueCount, 'Invalid password')
                    while (not args.cmdAuthSetupNonInteractive) and loopBreaker.increment():
                        password = AskForPassword(
                            f"{username} password  (between {PASSWORD_MIN_LEN} and {PASSWORD_MAX_LEN} characters): ",
                            default='',
                            defaultBehavior=defaultBehavior,
                        )
                        if valid_admin_password(password):
                            passwordConfirm = AskForPassword(
                                f"{username} password (again): ",
                                default='',
                                defaultBehavior=defaultBehavior,
                            )
                            if password and (password == passwordConfirm):
                                break
                            logging.error("Passwords do not match")

                    # write auth.env (used by htadmin and file-upload containers) and htpasswd (used by nginx)
                    if args.cmdAuthSetupNonInteractive:
                        set_admin_credentials(
                            authPaths,
                            username,
                            password_hash=args.authPasswordOpenssl,
                            htpasswd_hash=args.authPasswordHtpasswd,
                        )
                    else:
                        set_admin_credentials(authPaths, username, password=password)

                    if nginxAuthMode in ['basic', 'true']:
                        DisplayMessage(
                            'Additional local accounts can be created at https://localhost/auth/ when Malcolm is running',
                            defaultBehavior=defaultBehavior,
                        )
                    else:
                        DisplayMessage(
                            f'Authentication method is "{nginxAuthMode}", local credentials are only valid for OpenSearch endpoint, if enabled.',
                            defaultBehavior=defaultBehavior,
                        )

                # generate HTTPS self-signed certificates
                elif authItem[0] == 'webcerts':
                    generate_web_certs(authPaths, openssl=opensslBin, temp_dir=keygenTmpDir, debug=keygenDebug)

                elif authItem[0] == 'fwcerts':
                    generate_forwarder_certs(authPaths, openssl=opensslBin, temp_dir=keygenTmpDir, debug=keygenDebug)

                # create and populate connection parameters file for remote OpenSearch instance(s)
                elif authItem[0] == 'remoteos':
                    for instance in ['primary', 'secondary'][: 2 if args.composeProfile == PROFILE_MALCOLM else 1]:
                        openSearchCredFileName = authPaths.opensearch_curlrc(instance)
                        if (args.composeProfile != PROFILE_MALCOLM) or YesOrNo(
                            f'Store username/password for {instance} remote OpenSearch/Elasticsearch instance?',
                            default=False,
                            defaultBehavior=defaultBehavior,
                        ):
                            prevCurlContents = ParseCurlFile(openSearchCredFileName)

                            while True:
                                # prompt host, username and password
                                esUsername = None
                                esPassword = None
                                esPasswordConfirm = None

                                loopBreaker = CountUntilException(
                                    MaxAskForValueCount, 'Invalid OpenSearch/Elasticsearch username'
                                )
                                while loopBreaker.increment():
                                    esUsername = AskForString(
                                        "OpenSearch/Elasticsearch username",
                                        default=prevCurlContents['user'],
                                        defaultBehavior=defaultBehavior,
                                    )
                                    if valid_opensearch_username(esUsername):
                                        break
                                    logging.error("Username is blank (or contains a colon, which is not allowed)")

                                loopBreaker = CountUntilException(
                                    MaxAskForValueCount, 'Invalid OpenSearch/Elasticsearch password'
                                )
                                while loopBreaker.increment():
                                    esPassword = AskForPassword(
                                        f"{esUsername} password: ",
                                        default='',
                                        defaultBehavior=defaultBehavior,
                                    )
                                    if (
                                        (len(esPassword) == 0)
                                        and (prevCurlContents['password'] is not None)
                                        and YesOrNo(
                                            f'Use previously entered password for "{esUsername}"?',
                                            default=True,
                                            defaultBehavior=defaultBehavior,
                                        )
                                    ):
                                        esPassword = prevCurlContents['password']
                                        esPasswordConfirm = esPassword
                                    else:
                                        esPasswordConfirm = AskForPassword(
                                            f"{esUsername} password (again): ",
                                            default='',
                                            defaultBehavior=defaultBehavior,
                                        )
                                    if (esPassword == esPasswordConfirm) and (len(esPassword) > 0):
                                        break
                                    logging.error("Passwords do not match")

                                esSslVerify = YesOrNo(
                                    'Require SSL certificate validation for OpenSearch/Elasticsearch communication?',
                                    default=False,
                                    defaultBehavior=defaultBehavior,
                                )

                                # test the connection if we're interactive
                                if (
                                    not args.cmdAuthSetupNonInteractive
                                    and (
                                        test_connection_url := {
                                            'primary': osPrimaryUrl,
                                            'secondary': osSecondaryUrl,
                                        }.get(instance, '')
                                    )
                                    and (
                                        test_connection_mode := {
                                            'primary': osPrimaryMode,
                                            'secondary': osSecondaryMode,
                                        }.get(instance, '')
                                    )
                                    and ('remote' in test_connection_mode)
                                ):
                                    retcode, message = test_http_connection(
                                        url=test_connection_url,
                                        username=esUsername,
                                        password=esPassword,
                                        ssl_verify=esSslVerify,
                                    )
                                    if retcode == 200:
                                        DisplayMessage(
                                            f'{instance} {test_connection_mode} connection succeeded! ({retcode} {message})'
                                        )
                                        break
                                    elif YesOrNo(
                                        f'{instance} {test_connection_mode} connection failed: ({retcode} {message}). Ignore error?',
                                        default=True,
                                        defaultBehavior=defaultBehavior,
                                        yesLabel="Ignore Error",
                                        noLabel="Start Over",
                                    ):
                                        break

                            write_curlrc(openSearchCredFileName, esUsername, esPassword, ssl_verify=esSslVerify)

                        else:
                            clear_curlrc(openSearchCredFileName)

                # OpenSearch internal service account credentials
                elif authItem[0] == 'localos':
                    generate_local_opensearch_credentials(authPaths)

                # OpenSearch authenticate sender account credentials
                # https://opensearch.org/docs/latest/monitoring-plugins/alerting/monitors/#authenticate-sender-account
                elif authItem[0] == 'email':
                    # prompt username and password
                    emailPassword = None
                    emailPasswordConfirm = None
                    emailSender = AskForString("OpenSearch alerting email sender name", defaultBehavior=defaultBehavior)
                    loopBreaker = CountUntilException(MaxAskForValueCount, 'Invalid Email account username')
                    while loopBreaker.increment():
                        emailUsername = AskForString("Email account username", defaultBehavior=defaultBehavior)
                        if len(emailUsername) > 0:
                            break

                    loopBreaker = CountUntilException(MaxAskForValueCount, 'Invalid Email account password')
                    while loopBreaker.increment():
                        emailPassword = AskForPassword(
                            f"{emailUsername} password: ",
                            default='',
                            defaultBehavior=defaultBehavior,
                        )
                        emailPasswordConfirm = AskForPassword(
                            f"{emailUsername} password (again): ",
                            default='',
                            defaultBehavior=defaultBehavior,
                        )
                        if emailPassword and (emailPassword == emailPasswordConfirm):
                            break
                        logging.error("Passwords do not match")

                    # store the account in the OpenSearch keystore (created if it doesn't exist yet)
                    keystoreCtx = composeContext()
                    success, results = store_email_sender_credentials(
                        keystoreCtx, emailSender, emailUsername, emailPassword
                    )
                    if success:
                        logging.info(f"Email alert sender account variables stored: {', '.join(results)}")
                        if service_running(keystoreCtx, 'opensearch'):
                            DisplayMessage(
                                'OpenSearch reads its keystore when it starts. Restart Malcolm to use the new email sender account.',
                                defaultBehavior=defaultBehavior,
                            )
                    else:
                        logging.error("Failed to store email alert sender account variables (see the messages above)")

                elif authItem[0] == 'keycloak':
                    with pushd(args.configDir):
                        keycloakEnvFile = 'keycloak.env'
                        authCommonEnvFile = 'auth-common.env'
                        # changeMade tracks if the user made changes to the vars in an .env file
                        #   e.g., {'keycloak.env': True, 'auth-common.env': False}
                        changeMade = defaultdict(lambda: False)
                        # envValues is a dict (keyed by filename) of dicts of variable name/value pairs
                        #   e.g., {"keycloak.env": {"foo": "bar"}, "auth-common.env": {"bar": "baz"}}
                        envValues = defaultdict(lambda: defaultdict(str))

                        if os.path.isfile(keycloakEnvFile):
                            envValues[keycloakEnvFile].update(dotenvImported.dotenv_values(keycloakEnvFile))

                        if os.path.isfile(authCommonEnvFile):
                            envValues[authCommonEnvFile].update(dotenvImported.dotenv_values(authCommonEnvFile))

                        keyCloakOpts = (
                            # opt[0] - human readable description
                            # opt[1] - env. file
                            # opt[2] - env. variable name
                            # opt[3] - True == is a string, False == is a boolean
                            # opt[4] - can be blank
                            # opt[5] - is a secret
                            # opt[6] - default value
                            # opt[7] - valid auth mode(s) (set)
                            (
                                'Keycloak realm',
                                keycloakEnvFile,
                                'KEYCLOAK_AUTH_REALM',
                                True,
                                False,
                                False,
                                (
                                    args.authKeycloakRealm
                                    if args.authKeycloakRealm
                                    else envValues[keycloakEnvFile].get('KEYCLOAK_AUTH_REALM', 'master')
                                ),
                                (
                                    'keycloak',
                                    'keycloak_remote',
                                ),
                            ),
                            (
                                'Keycloak redirect URI',
                                keycloakEnvFile,
                                'KEYCLOAK_AUTH_REDIRECT_URI',
                                True,
                                False,
                                False,
                                (
                                    args.authKeycloakRedirectUri
                                    if args.authKeycloakRedirectUri
                                    else envValues[keycloakEnvFile].get('KEYCLOAK_AUTH_REDIRECT_URI', '/index.html')
                                ),
                                (
                                    'keycloak',
                                    'keycloak_remote',
                                ),
                            ),
                            (
                                'Keycloak URL',
                                keycloakEnvFile,
                                'KEYCLOAK_AUTH_URL',
                                True,
                                False,
                                False,
                                (
                                    args.authKeycloakUrl
                                    if args.authKeycloakUrl
                                    else envValues[keycloakEnvFile]['KEYCLOAK_AUTH_URL']
                                ),
                                (
                                    'keycloak',
                                    'keycloak_remote',
                                ),
                            ),
                            (
                                'Verify Keycloak SSL certificate',
                                keycloakEnvFile,
                                'KEYCLOAK_SSL_VERIFY',
                                False,
                                False,
                                False,
                                (
                                    args.authKeycloakSslVerify
                                    if args.authKeycloakSslVerify
                                    else str2bool(envValues[keycloakEnvFile]['KEYCLOAK_SSL_VERIFY'])
                                ),
                                ('keycloak_remote',),
                            ),
                            (
                                'Keycloak client ID',
                                keycloakEnvFile,
                                'KEYCLOAK_CLIENT_ID',
                                True,
                                True,
                                False,
                                (
                                    args.authKeycloakClientId
                                    if args.authKeycloakClientId
                                    else envValues[keycloakEnvFile]['KEYCLOAK_CLIENT_ID']
                                ),
                                (
                                    'keycloak',
                                    'keycloak_remote',
                                ),
                            ),
                            (
                                'Keycloak client secret (blank to retain the previous value)',
                                keycloakEnvFile,
                                'KEYCLOAK_CLIENT_SECRET',
                                True,
                                True,
                                True,
                                (
                                    args.authKeycloakClientSecret
                                    if args.authKeycloakClientSecret
                                    else envValues[keycloakEnvFile]['KEYCLOAK_CLIENT_SECRET']
                                ),
                                (
                                    'keycloak',
                                    'keycloak_remote',
                                ),
                            ),
                            (
                                'Required group(s) to which users must belong',
                                authCommonEnvFile,
                                'NGINX_REQUIRE_GROUP',
                                True,
                                True,
                                False,
                                (
                                    args.authRequireGroup
                                    if args.authRequireGroup
                                    else envValues[authCommonEnvFile]['NGINX_REQUIRE_GROUP']
                                ),
                                (
                                    'keycloak',
                                    'keycloak_remote',
                                ),
                            ),
                            (
                                'Required role(s) which users must be assigned',
                                authCommonEnvFile,
                                'NGINX_REQUIRE_ROLE',
                                True,
                                True,
                                False,
                                (
                                    args.authRequireRole
                                    if args.authRequireRole
                                    else envValues[authCommonEnvFile]['NGINX_REQUIRE_ROLE']
                                ),
                                (
                                    'keycloak',
                                    'keycloak_remote',
                                ),
                            ),
                            (
                                'Temporary Keycloak admin bootstrap username',
                                keycloakEnvFile,
                                'KC_BOOTSTRAP_ADMIN_USERNAME',
                                True,
                                True,
                                False,
                                (
                                    args.authKeycloakBootstrapUser
                                    if args.authKeycloakBootstrapUser
                                    else envValues[keycloakEnvFile]['KC_BOOTSTRAP_ADMIN_USERNAME']
                                ),
                                ('keycloak',),
                            ),
                            (
                                'Temporary Keycloak admin bootstrap password (blank to retain the previous value)',
                                keycloakEnvFile,
                                'KC_BOOTSTRAP_ADMIN_PASSWORD',
                                True,
                                True,
                                True,
                                (
                                    args.authKeycloakBootstrapPassword
                                    if args.authKeycloakBootstrapPassword
                                    else envValues[keycloakEnvFile]['KC_BOOTSTRAP_ADMIN_PASSWORD']
                                ),
                                ('keycloak',),
                            ),
                        )
                        # see comment on keyCloakOpts above for definitions
                        for opt in keyCloakOpts:
                            if nginxAuthMode in opt[7]:
                                loopBreaker = CountUntilException(MaxAskForValueCount, f'Invalid {opt[0]}')
                                while loopBreaker.increment():
                                    if opt[3]:
                                        tmpVal = (
                                            AskForString(
                                                opt[0],
                                                default=opt[6],
                                                defaultBehavior=defaultBehavior,
                                            )
                                            if (opt[5] == False)
                                            else AskForPassword(
                                                opt[0],
                                                default=opt[6],
                                                defaultBehavior=defaultBehavior,
                                            )
                                        )
                                    else:
                                        tmpVal = bool_to_str(
                                            YesOrNo(
                                                opt[0],
                                                default=opt[6],
                                                defaultBehavior=defaultBehavior,
                                            )
                                        )

                                    if (len(tmpVal) == 0) and (opt[5] == True):
                                        # if this is a password/secret and they
                                        #   leave it blank, retain the old value
                                        tmpVal = opt[6]

                                    if (len(tmpVal) > 0) or (opt[4] == True):
                                        if envValues[opt[1]][opt[2]] != tmpVal:
                                            changeMade[opt[1]] = True
                                        envValues[opt[1]][opt[2]] = tmpVal
                                        break
                                    else:
                                        logging.error(f"{opt[0]} cannot be empty")

                        # update .env file(s) with the new values, if any
                        for filename in [f for f, changed in changeMade.items() if changed]:
                            UpdateEnvFiles(
                                [
                                    EnvValue(
                                        True,
                                        filename,
                                        k,
                                        v,
                                    )
                                    for k, v in envValues[filename].items()
                                ],
                                stat.S_IRUSR | stat.S_IWUSR,
                            )

                        if not nginxAuthMode.startswith('keycloak'):
                            DisplayMessage(
                                f'Authentication method is "{nginxAuthMode}", Keycloak configuration will have no effect.',
                                defaultBehavior=defaultBehavior,
                            )

                elif authItem[0] == 'rbac':
                    authRbacEnabled = YesOrNo(
                        'Enable role-based access control?',
                        default=args.authRbacEnabled,
                        defaultBehavior=defaultBehavior,
                    )
                    with pushd(args.configDir):
                        UpdateEnvFiles(
                            [
                                EnvValue(
                                    True,
                                    authCommonEnvFile,
                                    'ROLE_BASED_ACCESS',
                                    str(authRbacEnabled).lower(),
                                ),
                            ],
                            stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH,
                        )

                    if authRbacEnabled:
                        DisplayMessage(
                            f'See Keycloak or {os.path.basename(authCommonEnvFile)} for realm roles.',
                            defaultBehavior=defaultBehavior,
                        )
                        if not nginxAuthMode.startswith('keycloak'):
                            DisplayMessage(
                                f'Authentication method is "{nginxAuthMode}", RBAC settings will have no effect.',
                                defaultBehavior=defaultBehavior,
                            )

                elif authItem[0] in ['netbox', 'postgres', 'keycloakdb']:
                    # Check for the presence of existing passwords prior to setting new NetBox/PostgreSQL passwords.
                    #   see cisagov/Malcolm#565 (NetBox fails to start due to invalid internal password
                    #   if NetBox passwords have been changed).
                    if (not existing_internal_secrets(authPaths, authItem[0])) or YesOrNo(
                        f'Internal passwords for {authItem[0]} already exist. Overwriting them will break access to a populated {authItem[0]} database. Are you sure?',
                        default=args.cmdAuthSetupNonInteractive,
                        defaultBehavior=defaultBehavior,
                    ):
                        generate_internal_secrets(authPaths, authItem[0])

                    else:
                        DisplayMessage(
                            f'Internal passwords for {authItem[0]} were left unmodified.',
                            defaultBehavior=defaultBehavior,
                        )

                elif (authItem[0] == 'netbox-remote-token') and (netboxMode == 'remote'):
                    # prompt Token
                    netboxToken = ''

                    netboxSecretFile = os.path.join(args.configDir, 'netbox-secret.env')
                    prevNetboxToken = None
                    if os.path.isfile(netboxSecretFile):
                        prevNetboxToken = dotenvImported.dotenv_values(netboxSecretFile).get('NETBOX_TOKEN', '')

                    loopBreaker = CountUntilException(MaxAskForValueCount, 'Invalid NetBox API token')
                    while loopBreaker.increment():
                        netboxToken = AskForString(
                            f"Remote NetBox instance API token (40 characters): ",
                            default=args.authNetBoxRemoteToken or prevNetboxToken,
                            defaultBehavior=defaultBehavior,
                        ).lower()
                        if valid_netbox_token(netboxToken):
                            break
                        logging.error("Invalid NetBox API token")

                    with pushd(args.configDir):
                        UpdateEnvFiles(
                            [
                                EnvValue(
                                    True,
                                    'netbox-secret.env',
                                    'NETBOX_TOKEN',
                                    netboxToken,
                                ),
                            ],
                            stat.S_IRUSR | stat.S_IWUSR,
                        )

                elif authItem[0] == 'valkey':
                    generate_internal_secrets(authPaths, 'valkey')

                elif authItem[0] == 'arkime':
                    # prompt password
                    arkimePassword = None
                    arkimePasswordConfirm = None

                    loopBreaker = CountUntilException(MaxAskForValueCount, 'Invalid password hash secret')
                    while (not args.cmdAuthSetupNonInteractive) and loopBreaker.increment():
                        arkimePassword = AskForPassword(
                            f"Arkime password hash secret: ",
                            default='',
                            defaultBehavior=defaultBehavior,
                        )
                        if arkimePassword:
                            arkimePasswordConfirm = AskForPassword(
                                f"Arkime password hash secret (again): ",
                                default='',
                                defaultBehavior=defaultBehavior,
                            )
                            if arkimePassword and (arkimePassword == arkimePasswordConfirm):
                                break
                            logging.error("Passwords do not match")

                    if (not arkimePassword) and args.cmdAuthSetupNonInteractive and args.authArkimePassword:
                        arkimePassword = args.authArkimePassword

                    # prompt WISE pin
                    arkimeWisePin = None
                    arkimeWisePinConfirm = None

                    loopBreaker = CountUntilException(MaxAskForValueCount, 'Invalid WISE web config code')
                    while (not args.cmdAuthSetupNonInteractive) and loopBreaker.increment():
                        arkimeWisePin = AskForPassword(
                            f"Arkime WISE web config code: ",
                            default='',
                            defaultBehavior=defaultBehavior,
                        )
                        if arkimeWisePin:
                            arkimeWisePinConfirm = AskForPassword(
                                f"Arkime WISE web config code (again): ",
                                default='',
                                defaultBehavior=defaultBehavior,
                            )
                            if arkimeWisePin and (arkimeWisePin == arkimeWisePinConfirm):
                                break
                            logging.error("Values do not match")
                        else:
                            break

                    if (not arkimeWisePin) and args.cmdAuthSetupNonInteractive and args.authArkimeWisePin:
                        arkimeWisePin = args.authArkimeWisePin

                    with pushd(args.configDir):
                        UpdateEnvFiles(
                            [
                                EnvValue(
                                    bool(arkimePassword),
                                    'arkime-secret.env',
                                    'ARKIME_PASSWORD_SECRET',
                                    arkimePassword,
                                ),
                                EnvValue(
                                    bool(arkimeWisePin),
                                    'arkime-secret.env',
                                    'ARKIME_WISE_CONFIG_PIN_CODE',
                                    arkimeWisePin,
                                ),
                            ],
                            stat.S_IRUSR | stat.S_IWUSR,
                        )

                elif authItem[0] == 'standalone':
                    prepare_standalone_hedgehog(authPaths)
                    DisplayMessage(
                        f'Log forwarding is now disabled. To forward logs again later, set FILEBEAT_MAIN_LOGS to true in {os.path.join(args.configDir, "filebeat.env")}; nothing else will change it back.',
                        defaultBehavior=defaultBehavior,
                    )

                elif authItem[0].endswith('xfwcerts'):
                    if args.composeProfile == PROFILE_MALCOLM:
                        DisplayMessage(
                            'Run auth_setup on the sensor and select "Receive client certificates from Malcolm"',
                            defaultBehavior=defaultBehavior,
                        )
                        # generate new client key/crt and send it
                        with tempfile.TemporaryDirectory(dir=MalcolmTmpPath) as tmpCertDir:
                            with pushd(tmpCertDir):
                                clientCaCrt, clientCrt, clientKey = generate_transfer_client_certs(
                                    authPaths,
                                    tmpCertDir,
                                    openssl=opensslBin,
                                    temp_dir=keygenTmpDir,
                                    debug=keygenDebug,
                                )

                                with Popen(
                                    [txRxScript, '-t', clientCaCrt, clientCrt, clientKey],
                                    stdout=PIPE,
                                    stderr=STDOUT,
                                    bufsize=0 if MainDialog else -1,
                                ) as p:
                                    if MainDialog:
                                        DisplayProgramBox(
                                            fileDescriptor=p.stdout.fileno(),
                                            text='ssl-client-transmit',
                                            clearScreen=True,
                                        )
                                    else:
                                        while True:
                                            output = p.stdout.readline()
                                            if (len(output) == 0) and (p.poll() is not None):
                                                break
                                            if output:
                                                print(output.decode('utf-8').rstrip())
                                            else:
                                                time.sleep(0.5)

                                    p.poll()
                    else:
                        receiveClientCerts = True
                        # use tx-rx-secure.sh (via croc) to get certs from Malcolm
                        DisplayMessage(
                            'Run auth_setup on Malcolm and select "Transfer self-signed client certificates..."',
                            defaultBehavior=defaultBehavior,
                        )

                        tx_ip = None
                        rx_token = None
                        loopBreaker = CountUntilException(
                            MaxAskForValueCount, 'Invalid Malcolm Server IP and/or code phrase'
                        )
                        while (not args.cmdAuthSetupNonInteractive) and loopBreaker.increment():
                            values = AskForStrings(
                                prompt='Receive client certificates from Malcolm',
                                labels=['Malcolm Server IP', 'Single-use Code Phrase'],
                                defaultBehavior=defaultBehavior,
                            )
                            if (len(values) == 2) and (len(values[0]) >= 3) and (len(values[1]) >= 11):
                                tx_ip = values[0]
                                rx_token = values[1]
                                break

                        if tx_ip and rx_token:
                            remove_received_client_certs(authPaths)

                            with Popen(
                                [txRxScript, '-s', tx_ip, '-r', rx_token, '-o', authPaths.filebeat_certs_dir],
                                stdout=PIPE,
                                stderr=STDOUT,
                                bufsize=0 if MainDialog else -1,
                            ) as p:
                                if MainDialog:
                                    DisplayProgramBox(
                                        fileDescriptor=p.stdout.fileno(),
                                        text='ssl-client-receive',
                                        clearScreen=True,
                                    )
                                else:
                                    while True:
                                        output = p.stdout.readline()
                                        if (len(output) == 0) and (p.poll() is not None):
                                            break
                                        if output:
                                            print(output.decode('utf-8').rstrip())
                                        else:
                                            time.sleep(0.5)

                                p.poll()

    finally:
        if MainDialog and (not args.cmdAuthSetupNonInteractive):
            ClearScreen()


###################################################################################################
# main
def main():
    global args
    global dockerBin
    global dockerComposeBin
    global dockerComposeYaml
    global opensslBin
    global shuttingDown
    global yamlImported
    global dotenvImported

    # extract arguments from the command line
    # print (sys.argv[1:]);
    parser = argparse.ArgumentParser(
        description='Malcolm control script',
        add_help=True,
        usage=f'{ScriptName} <arguments>',
    )
    parser.add_argument(
        '--verbose',
        '-v',
        action='count',
        default=get_verbosity_env_var_count("VERBOSITY"),
        help='Increase verbosity (e.g., -v, -vv, etc.)',
    )
    parser.add_argument(
        '-f',
        '--file',
        required=False,
        dest='composeFile',
        metavar='<string>',
        type=str,
        default=os.getenv('MALCOLM_COMPOSE_FILE', os.path.join(GetMalcolmPath(), 'docker-compose.yml')),
        help='docker-compose YML file',
    )
    parser.add_argument(
        '-e',
        '--environment-dir',
        required=False,
        dest='configDir',
        metavar='<string>',
        type=str,
        default=os.getenv('MALCOLM_CONFIG_DIR', None),
        help="Directory containing Malcolm's .env files",
    )
    parser.add_argument(
        '-p',
        '--profile',
        required=False,
        dest='composeProfile',
        metavar='<string>',
        type=str,
        default=None,
        help='docker-compose profile to enable',
    )
    parser.add_argument(
        '-r',
        '--runtime',
        required=False,
        dest='runtimeBin',
        metavar='<string>',
        type=str,
        default=os.getenv('MALCOLM_CONTAINER_RUNTIME', ''),
        help='Container runtime binary (e.g., docker, podman)',
    )
    parser.add_argument(
        '--no-tmpdir-override',
        required=False,
        dest='noTmpDirOverride',
        type=str2bool,
        nargs='?',
        const=True,
        default=str2bool(os.getenv('MALCOLM_NO_TMPDIR_OVERRIDE', default='False')),
        help="Don't override TMPDIR for compose commands",
    )

    operationsGroup = parser.add_argument_group('Runtime Control')
    operationsGroup.add_argument(
        '--start',
        dest='cmdStart',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Start Malcolm",
    )
    operationsGroup.add_argument(
        '--restart',
        dest='cmdRestart',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Stop and restart Malcolm",
    )
    operationsGroup.add_argument(
        '--stop',
        dest='cmdStop',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Stop Malcolm",
    )
    operationsGroup.add_argument(
        '--wipe',
        dest='cmdWipe',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Stop Malcolm and delete all data",
    )

    authSetupGroup = parser.add_argument_group('Authentication Setup')
    authSetupGroup.add_argument(
        '--auth',
        dest='cmdAuthSetup',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Configure Malcolm authentication",
    )
    authSetupGroup.add_argument(
        '--auth-noninteractive',
        dest='cmdAuthSetupNonInteractive',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Configure Malcolm authentication (noninteractive using arguments provided)",
    )
    authSetupGroup.add_argument(
        '--auth-method',
        dest='authMode',
        required=False,
        metavar='<basic|ldap|keycloak|keycloak_remote|no_authentication>',
        type=str,
        default='',
        help='Authentication method (for --auth-noninteractive)',
    )
    authSetupGroup.add_argument(
        '--auth-ldap-mode',
        dest='ldapServerType',
        required=False,
        metavar='<openldap|winldap>',
        type=str,
        default=None,
        help='LDAP server compatibility type (for --auth-noninteractive when --auth-method is ldap)',
    )
    authSetupGroup.add_argument(
        '--auth-ldap-start-tls',
        dest='ldapStartTLS',
        type=str2bool,
        metavar="true|false",
        nargs='?',
        const=True,
        default=False,
        help="Use StartTLS (rather than LDAPS) for LDAP connection security (for --auth-noninteractive when --auth-method is ldap)",
    )
    authSetupGroup.add_argument(
        '--auth-admin-username',
        dest='authUserName',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Administrator username (for --auth-noninteractive)',
    )
    authSetupGroup.add_argument(
        '--auth-admin-password-openssl',
        dest='authPasswordOpenssl',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Administrator password hash from "openssl -passwd -6" (for --auth-noninteractive)',
    )
    authSetupGroup.add_argument(
        '--auth-admin-password-htpasswd',
        dest='authPasswordHtpasswd',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Administrator password hash from "htpasswd -n -B username | cut -d: -f2" (for --auth-noninteractive)',
    )
    authSetupGroup.add_argument(
        '--auth-arkime-password',
        dest='authArkimePassword',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Password hash secret for Arkime viewer (for --auth-noninteractive)',
    )
    authSetupGroup.add_argument(
        '--auth-arkime-wise-pin',
        dest='authArkimeWisePin',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='WISE web config code for Arkime (for --auth-noninteractive)',
    )
    authSetupGroup.add_argument(
        '--auth-generate-webcerts',
        dest='authGenWebCerts',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="(Re)generate self-signed certificates for HTTPS access (for --auth-noninteractive)",
    )
    authSetupGroup.add_argument(
        '--auth-generate-fwcerts',
        dest='authGenFwCerts',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="(Re)generate self-signed certificates for a remote log forwarder",
    )
    authSetupGroup.add_argument(
        '--auth-standalone-hedgehog',
        dest='authStandaloneHedgehog',
        type=str2bool,
        metavar="true|false",
        nargs='?',
        const=True,
        default=False,
        help="Prepare startup files for standalone Hedgehog (no log forwarding) (for --auth-noninteractive with the hedgehog run profile)",
    )
    authSetupGroup.add_argument(
        '--auth-netbox-token',
        dest='authNetBoxRemoteToken',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='API token for remote NetBox instance (for --auth-noninteractive when NETBOX_MODE=remote in netbox-common.env)',
    )
    authSetupGroup.add_argument(
        '--auth-generate-netbox-passwords',
        dest='authGenNetBoxPasswords',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="(Re)generate internal passwords for NetBox",
    )
    authSetupGroup.add_argument(
        '--auth-generate-valkey-password',
        dest='authGenValkeyPassword',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="(Re)generate internal passwords for Valkey",
    )
    authSetupGroup.add_argument(
        '--auth-generate-postgres-password',
        dest='authGenPostgresPassword',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="(Re)generate internal superuser passwords for PostgreSQL",
    )
    authSetupGroup.add_argument(
        '--auth-generate-opensearch-internal-creds',
        dest='authGenOpensearchCreds',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="(Re)generate internal credentials for embedded OpenSearch instance",
    )
    authSetupGroup.add_argument(
        '--auth-generate-keycloak-db-password',
        dest='authGenKeycloakDbPassword',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="(Re)generate internal passwords for Keycloak's PostgreSQL database",
    )
    authSetupGroup.add_argument(
        '--auth-keycloak-realm',
        dest='authKeycloakRealm',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Keycloak realm',
    )
    authSetupGroup.add_argument(
        '--auth-keycloak-redirect-uri',
        dest='authKeycloakRedirectUri',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Keycloak redirect URI',
    )
    authSetupGroup.add_argument(
        '--auth-keycloak-url',
        dest='authKeycloakUrl',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Keycloak URL',
    )
    authSetupGroup.add_argument(
        '--auth-keycloak-ssl-verify',
        dest='authKeycloakSslVerify',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Verify Keycloak SSL certificate (when --auth-method is keycloak_remote)",
    )
    authSetupGroup.add_argument(
        '--auth-keycloak-client-id',
        dest='authKeycloakClientId',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Keycloak client ID',
    )
    authSetupGroup.add_argument(
        '--auth-keycloak-client-secret',
        dest='authKeycloakClientSecret',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Keycloak client secret',
    )
    authSetupGroup.add_argument(
        '--auth-keycloak-bootstrap-user',
        dest='authKeycloakBootstrapUser',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Temporary Keycloak admin bootstrap username',
    )
    authSetupGroup.add_argument(
        '--auth-keycloak-bootstrap-password',
        dest='authKeycloakBootstrapPassword',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Temporary Keycloak admin bootstrap password',
    )
    authSetupGroup.add_argument(
        '--auth-require-group',
        dest='authRequireGroup',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Required group(s) to which users must belong (--auth-method is keycloak|keycloak_remote)',
    )
    authSetupGroup.add_argument(
        '--auth-require-role',
        dest='authRequireRole',
        required=False,
        metavar='<string>',
        type=str,
        default='',
        help='Required role(s) which users must be assigned (--auth-method is keycloak|keycloak_remote)',
    )
    authSetupGroup.add_argument(
        '--auth-role-based-access-control',
        dest='authRbacEnabled',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help='Enable Role-Based Access Control (--auth-method is keycloak|keycloak_remote)',
    )

    logsAndStatusGroup = parser.add_argument_group('Logs and Status')
    logsAndStatusGroup.add_argument(
        '-l',
        '--logs',
        dest='cmdLogs',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Tail Malcolm logs",
    )
    logsAndStatusGroup.add_argument(
        '--lines',
        dest='logLineCount',
        type=posInt,
        nargs='?',
        const=False,
        default=None,
        help='Number of log lines to output. Outputs all lines by default (only for logs operation)',
    )
    logsAndStatusGroup.add_argument(
        '--status',
        dest='cmdStatus',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Display status of Malcolm components",
    )
    logsAndStatusGroup.add_argument(
        '--urls',
        dest='cmdPrintURLs',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Display Malcolm URLs",
    )
    logsAndStatusGroup.add_argument(
        '-s',
        '--service',
        required=False,
        dest='service',
        metavar='<string>',
        nargs='*',
        type=str,
        default=None,
        help='docker-compose service(s) (only applies to some operations)',
    )
    logsAndStatusGroup.add_argument(
        '-q',
        '--quiet',
        dest='quiet',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Don't show logs as part of start/stop operations",
    )

    netboxGroup = parser.add_argument_group('NetBox Backup, Restore and Plugins')
    netboxGroup.add_argument(
        '--netbox-backup',
        dest='netboxBackupFile',
        required=False,
        metavar='<string>',
        type=str,
        default=None,
        help='Filename to which to back up NetBox configuration database',
    )
    netboxGroup.add_argument(
        '--netbox-restore',
        dest='netboxRestoreFile',
        required=False,
        metavar='<string>',
        type=str,
        default=None,
        help='Filename from which to restore NetBox configuration database',
    )
    netboxGroup.add_argument(
        '--netbox-fetch-plugin-requirements',
        dest='cmdNetboxFetchPluginRequirements',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Save wheels for NetBox custom plugins' requirements in ./netbox/custom-plugins/requirements "
        "(requires network access)",
    )

    try:
        args = parser.parse_args()
    except SystemExit as e:
        if e.code == 2:
            parser.print_help()
        sys.exit(e.code)

    args.verbose = set_logging(
        os.getenv("LOGLEVEL", ""),
        args.verbose,
        set_traceback_limit=True,
        logfmt='%(message)s',
    )
    logging.debug(os.path.join(ScriptPath, ScriptName))
    logging.debug(f"Arguments: {sys.argv[1:]}")
    logging.debug(f"Arguments: {args}")
    logging.info(f"Malcolm path: {GetMalcolmPath()}")

    # handle sigint and sigterm for graceful shutdown
    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    yamlImported = YAMLDynamic(debug=log_level_is_debug(args.verbose))
    logging.info(f"Imported yaml: {yamlImported}")
    if not yamlImported:
        exit(2)

    dotenvImported = DotEnvDynamic(debug=log_level_is_debug(args.verbose))
    logging.info(f"Imported dotenv: {dotenvImported}")
    if not dotenvImported:
        exit(2)

    if not IsDockerComposeFile(args.composeFile):
        raise Exception(
            f'{args.composeFile} must be a docker-compose YAML file '
            '(to deploy Malcolm on Kubernetes, use the Malcolm Helm chart: https://github.com/idaholab/Malcolm-Helm)'
        )

    with pushd(GetMalcolmPath()):
        # don't run this as root
        if (pyPlatform != PLATFORM_WINDOWS) and (
            (os.getuid() == 0) or (os.geteuid() == 0) or (getpass.getuser() == 'root')
        ):
            raise Exception(f'{ScriptName} should not be run as root')

        # if .env directory is unspecified, use the default ./config directory
        for firstLoop in (True, False):
            if (args.configDir is None) or (not os.path.isdir(args.configDir)):
                if firstLoop:
                    if args.configDir is None:
                        args.configDir = os.path.join(GetMalcolmPath(), 'config')
                    try:
                        os.makedirs(args.configDir)
                    except OSError as exc:
                        if (exc.errno == errno.EEXIST) and os.path.isdir(args.configDir):
                            pass
                        else:
                            raise
                else:
                    raise Exception("Could not determine configuration directory containing Malcolm's .env files")

        # create local temporary directory for docker-compose because we may have noexec on /tmp
        try:
            os.makedirs(MalcolmTmpPath)
        except OSError as exc:
            if (exc.errno == errno.EEXIST) and os.path.isdir(MalcolmTmpPath):
                pass
            else:
                raise

        # docker-compose use local temporary path
        osEnv = os.environ.copy()
        if not args.noTmpDirOverride:
            osEnv['TMPDIR'] = MalcolmTmpPath

        # identify runtime engine
        runtimeBinSrc = ''
        if args.runtimeBin:
            dockerBin = args.runtimeBin
            runtimeBinSrc = 'specified'
        else:
            processEnvFile = os.path.join(args.configDir, 'process.env')
            try:
                if os.path.isfile(processEnvFile):
                    dockerBin = dotenvImported.get_key(processEnvFile, CONTAINER_RUNTIME_KEY)
                    runtimeBinSrc = os.path.basename(processEnvFile)
                    # process.env files written for Malcolm's old Kubernetes deployment method say "kubernetes" here
                    if dockerBin == 'kubernetes':
                        dockerBin = None
                else:
                    runtimeBinSrc = 'process.env not found'
            except Exception as e:
                runtimeBinSrc = f'exception ({e})'
        if not dockerBin:
            dockerBin = 'docker.exe' if ((pyPlatform == PLATFORM_WINDOWS) and which('docker.exe')) else 'docker'
            runtimeBinSrc = 'default'
        logging.info(f"Container runtime ({runtimeBinSrc}): {dockerBin}")

        # make sure docker and docker compose are available
        err, out = run_process([dockerBin, 'info'], debug=log_level_is_debug(args.verbose))
        if err != 0:
            raise Exception(f'{ScriptName} requires docker, please run install.py')
        # first check if compose is available as a docker plugin
        dockerComposeBin = (dockerBin, 'compose')
        err, out = run_process(
            [dockerComposeBin, '--profile', PROFILE_MALCOLM, '-f', args.composeFile, 'version'],
            env=osEnv,
            debug=log_level_is_debug(args.verbose),
        )
        if err != 0:
            if (pyPlatform == PLATFORM_WINDOWS) and which('docker-compose.exe'):
                dockerComposeBin = 'docker-compose.exe'
            elif which('docker-compose'):
                dockerComposeBin = 'docker-compose'
            elif os.path.isfile('/usr/libexec/docker/cli-plugins/docker-compose'):
                dockerComposeBin = '/usr/libexec/docker/cli-plugins/docker-compose'
            elif os.path.isfile('/usr/local/opt/docker-compose/bin/docker-compose'):
                dockerComposeBin = '/usr/local/opt/docker-compose/bin/docker-compose'
            elif os.path.isfile('/usr/local/bin/docker-compose'):
                dockerComposeBin = '/usr/local/bin/docker-compose'
            elif os.path.isfile('/usr/bin/docker-compose'):
                dockerComposeBin = '/usr/bin/docker-compose'
            else:
                dockerComposeBin = 'docker-compose'
            err, out = run_process(
                [dockerComposeBin, '--profile', PROFILE_MALCOLM, '-f', args.composeFile, 'version'],
                env=osEnv,
                debug=log_level_is_debug(args.verbose),
            )
        if err != 0:
            raise Exception(f'{ScriptName} requires docker compose, please run install.py')

        # load compose file YAML (used to find some volume bind mount locations)
        with open(args.composeFile, 'r') as cf:
            dockerComposeYaml = yamlImported.YAML(typ='safe', pure=True).load(cf)

        # identify running profile
        runProfileSrc = ''
        if not args.composeProfile:
            profileEnvFile = os.path.join(args.configDir, 'process.env')
            try:
                if os.path.isfile(profileEnvFile):
                    args.composeProfile = dotenvImported.get_key(profileEnvFile, PROFILE_KEY)
                    runProfileSrc = os.path.basename(profileEnvFile)
                else:
                    logging.warning('process.env not found')
            except Exception as e:
                runProfileSrc = f'exception ({e})'
        else:
            runProfileSrc = 'specified'
        if (not args.composeProfile) or (
            (args.composeProfile not in (PROFILE_MALCOLM, PROFILE_HEDGEHOG)) and str2bool(args.composeProfile)
        ):
            args.composeProfile = PROFILE_MALCOLM
            runProfileSrc = runProfileSrc or 'default'
        logging.info(f"Run profile ({runProfileSrc}): {args.composeProfile}")

        # identify openssl binary
        opensslBin = 'openssl.exe' if ((pyPlatform == PLATFORM_WINDOWS) and which('openssl.exe')) else 'openssl'

        # if executed via a symlink, figure out what was intended via the symlink name
        if os.path.islink(os.path.join(ScriptPath, ScriptName)):
            if ScriptName == "logs":
                args.cmdLogs = True
            elif ScriptName == "status":
                args.cmdStatus = True
            elif ScriptName == "start":
                args.cmdStart = True
            elif ScriptName == "restart":
                args.cmdRestart = True
            elif ScriptName == "stop":
                args.cmdStop = True
            elif ScriptName == "wipe":
                args.cmdWipe = True
            elif ScriptName.startswith("auth"):
                args.cmdAuthSetup = True
            elif ScriptName == "netbox-backup":
                args.netboxBackupFile = ""
            elif ScriptName == "netbox-fetch-plugin-requirements":
                args.cmdNetboxFetchPluginRequirements = True
            elif ScriptName == "netbox-restore" and (
                (not args.netboxRestoreFile) or (not os.path.isfile(args.netboxRestoreFile))
            ):
                raise Exception('NetBox configuration database file must be specified with --netbox-restore')

        # the compose file references various .env files in just about every operation this script does,
        # so make sure they exist right off the bat
        checkEnvFilesAndValues()
        checkWiseFile()

        # download NetBox plugin requirements (first, so a restart in the same command picks them up)
        if args.cmdNetboxFetchPluginRequirements:
            netboxFetchPluginRequirements()

        # stop Malcolm (and wipe data if requested)
        if args.cmdRestart or args.cmdStop or args.cmdWipe:
            stop(wipe=args.cmdWipe)

        # configure Malcolm authentication
        if args.cmdAuthSetup or args.cmdAuthSetupNonInteractive:
            authSetup()

        # start Malcolm
        if args.cmdStart or args.cmdRestart:
            start()

        # tail Malcolm logs
        if ((not args.quiet) and (args.cmdStart or args.cmdRestart)) or args.cmdLogs:
            logs()

        # display Malcolm status
        if args.cmdStatus:
            status()

        # display Malcolm URLS
        if args.cmdPrintURLs:
            printURLs()

        # backup NetBox files
        if args.netboxBackupFile is not None:
            print(f"NetBox configuration database saved to {netboxBackup(args.netboxBackupFile)}")

        # restore NetBox files
        if args.netboxRestoreFile is not None:
            netboxRestore(args.netboxRestoreFile)


if __name__ == '__main__':
    main()
    if coloramaImported:
        print(Style.RESET_ALL)
