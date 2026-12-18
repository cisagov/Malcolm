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

# before anything imports a third-party module: use the modules in the Malcolm directory's .venv
from malcolm_utils import add_local_venv

LOCAL_VENV_SITE_PACKAGES, LOCAL_VENV_PROBLEM = add_local_venv(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))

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
    AskForStrings,
    BoundPath,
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
    UpdateEnvFiles,
    UserInputDefaultsBehavior,
    YAMLDynamic,
    SYSTEM_INFO,
)

from malcolm_utils import (
    CountUntilException,
    deep_get,
    EscapeAnsi,
    flatten,
    get_iterable,
    get_primary_ip,
    get_verbosity_env_var_count,
    LoadStrIfJson,
    log_level_is_debug,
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

from control_reingest import find_processed_pcaps, publish_processed_pcaps
from scripts.malcolm_auth import (
    AuthPaths,
    ComposeContext,
    find_tx_rx_script,
    generate_transfer_client_certs,
    keystore_op,
    install_received_client_certs,
)

from collections import namedtuple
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
            runAuthInstaller()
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
# Configure authentication with the installer (install.py --auth), in a child process so control.py
#   doesn't import the installer. Returns its exit code.
def runAuthInstaller():
    global args

    cmd = [
        sys.executable,
        os.path.join(ScriptPath, 'install.py'),
        '--auth',
        '--environment-dir-input',
        args.configDir,
        '--environment-dir-output',
        args.configDir,
        '--compose-file',
        args.composeFile,
    ]
    if log_level_is_debug(args.verbose):
        cmd.append('--debug')
    logging.debug(f'Running {cmd}')
    # stdin/stdout/stderr are inherited, so the installer's interface takes over this terminal (or
    #   opens its own window)
    with Popen(cmd, cwd=GetMalcolmPath()) as p:
        return p.wait()


###################################################################################################
# Stream a croc transfer's output: in the dialog program box when dialog is available, otherwise to
#   the terminal.
def streamTransfer(cmd, title):
    with Popen(cmd, stdout=PIPE, stderr=STDOUT, bufsize=0 if MainDialog else -1) as p:
        if MainDialog:
            DisplayProgramBox(fileDescriptor=p.stdout.fileno(), text=title, clearScreen=True)
        else:
            while True:
                output = p.stdout.readline()
                if (len(output) == 0) and (p.poll() is not None):
                    break
                if output:
                    print(output.decode('utf-8').rstrip())
                else:
                    time.sleep(0.5)
        return p.wait()


###################################################################################################
# Transfer client certificates for log forwarding with croc: Malcolm generates a new client
#   certificate and sends it; a Hedgehog receives it into filebeat/certs.
def transferCerts():
    global args
    global opensslBin

    txRxScript = find_tx_rx_script(GetMalcolmPath(), platform_name=pyPlatform)
    if not txRxScript:
        raise Exception('Transferring client certificates requires croc and tx-rx-secure.sh')

    authPaths = AuthPaths(malcolm_path=GetMalcolmPath(), config_dir=args.configDir)
    defaultBehavior = UserInputDefaultsBehavior.DefaultsPrompt
    try:
        if args.composeProfile == PROFILE_MALCOLM:
            DisplayMessage(
                'Run ./scripts/transfer_certs on the sensor to receive the client certificates',
                defaultBehavior=defaultBehavior,
            )
            # generate a new client key/crt and send it
            with tempfile.TemporaryDirectory(dir=MalcolmTmpPath) as tmpCertDir:
                with pushd(tmpCertDir):
                    clientCaCrt, clientCrt, clientKey = generate_transfer_client_certs(
                        authPaths,
                        tmpCertDir,
                        openssl=opensslBin,
                        temp_dir=MalcolmTmpPath if os.path.isdir(str(MalcolmTmpPath)) else None,
                        debug=log_level_is_debug(args.verbose),
                    )
                    return streamTransfer(
                        [txRxScript, '-t', clientCaCrt, clientCrt, clientKey],
                        'ssl-client-transmit',
                    )

        else:
            # use tx-rx-secure.sh (via croc) to get certs from Malcolm
            DisplayMessage(
                'Run ./scripts/transfer_certs on Malcolm to send the client certificates',
                defaultBehavior=defaultBehavior,
            )
            loopBreaker = CountUntilException(MaxAskForValueCount, 'Invalid Malcolm Server IP and/or code phrase')
            while loopBreaker.increment():
                values = AskForStrings(
                    prompt='Receive client certificates from Malcolm',
                    labels=['Malcolm Server IP', 'Single-use Code Phrase'],
                    defaultBehavior=defaultBehavior,
                )
                if (len(values) == 2) and (len(values[0]) >= 3) and (len(values[1]) >= 11):
                    # receive into an empty directory, and replace the certificates in filebeat/certs
                    #   only once all three have arrived: a failed or interrupted transfer leaves the
                    #   ones there working
                    os.makedirs(authPaths.filebeat_certs_dir, exist_ok=True)
                    with tempfile.TemporaryDirectory(
                        dir=os.path.dirname(os.path.abspath(authPaths.filebeat_certs_dir)), prefix='.certs-received-'
                    ) as receivedDir:
                        result = streamTransfer(
                            [txRxScript, '-s', values[0], '-r', values[1], '-o', receivedDir],
                            'ssl-client-receive',
                        )
                        if result != 0:
                            logging.error('The client certificates were not received; the existing ones were left as they were')
                            return result
                        try:
                            install_received_client_certs(authPaths, receivedDir)
                        except Exception as e:
                            logging.error(f'{e}; the existing ones were left as they were')
                            return 1
                        return 0
            return 1

    except DialogCanceledException:
        return 1

    finally:
        if MainDialog:
            ClearScreen()


###################################################################################################
# Run the operations the command line asked for, in order
def runRequestedOperations():
    global args

    # download NetBox plugin requirements (first, so a restart in the same command picks them up)
    if args.cmdNetboxFetchPluginRequirements:
        netboxFetchPluginRequirements()

    # configure Malcolm authentication, then transfer client certificates for log forwarding.
    #   These come before stopping Malcolm, and a failure ends the run with its exit code: a
    #   change that didn't go through isn't followed by a (re)start that looks like it did, and
    #   --restart doesn't take Malcolm down for nothing.
    if args.cmdAuthSetup:
        authResult = runAuthInstaller()
        if authResult != 0:
            logging.error(f"Configuring authentication failed (exit code {authResult})")
            sys.exit(authResult)

    if args.cmdTransferCerts:
        transferResult = transferCerts()
        if transferResult != 0:
            logging.error(f"Transferring client certificates failed (exit code {transferResult})")
            sys.exit(transferResult)

    # stop Malcolm (and wipe data if requested)
    if args.cmdRestart or args.cmdStop or args.cmdWipe:
        stop(wipe=args.cmdWipe)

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

    operationsGroup.add_argument(
        '--reingest-pcaps',
        dest='cmdReingestPcaps',
        action='store_true',
        help='Preview up to 10 previously processed PCAPs for replay (read-only unless --reingest-apply is given)',
    )
    operationsGroup.add_argument(
        '--reingest-apply',
        dest='reingestApply',
        action='store_true',
        help='With --reingest-pcaps, publish new copies for processing (never erase the originals)',
    )
    operationsGroup.add_argument(
        '--reingest-limit',
        dest='reingestLimit',
        type=int,
        default=10,
        metavar='<1-100>',
        help='Maximum number of original captures to replay in one invocation (default: 10)',
    )

    authSetupGroup = parser.add_argument_group('Authentication Setup')
    authSetupGroup.add_argument(
        '--auth',
        dest='cmdAuthSetup',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Configure Malcolm authentication (runs install.py --auth)",
    )
    authSetupGroup.add_argument(
        '--transfer-certs',
        dest='cmdTransferCerts',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        help="Transfer client certificates for log forwarding: Malcolm sends, a Hedgehog receives (requires croc)",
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
    if LOCAL_VENV_PROBLEM:
        logging.warning(LOCAL_VENV_PROBLEM)
    elif LOCAL_VENV_SITE_PACKAGES:
        logging.debug(f"Using Python modules from {LOCAL_VENV_SITE_PACKAGES}")
    logging.debug(os.path.join(ScriptPath, ScriptName))
    logging.debug(f"Arguments: {sys.argv[1:]}")
    logging.debug(f"Arguments: {args}")
    logging.info(f"Malcolm path: {GetMalcolmPath()}")

    # This preview-first operation must not stop/wipe containers or run the
    # normal initialization path (which may update env files). Do not require
    # Docker to be running to inspect previously processed captures.
    if args.reingestApply and not args.cmdReingestPcaps:
        parser.error('--reingest-apply requires --reingest-pcaps')
    if args.cmdReingestPcaps:
        if ScriptName != 'control.py' or any(
            (
                args.cmdWipe, args.cmdStop, args.cmdStart, args.cmdRestart,
                args.cmdLogs, args.cmdStatus, args.cmdAuthSetup, args.cmdTransferCerts,
                args.cmdPrintURLs, args.cmdNetboxFetchPluginRequirements,
                args.netboxBackupFile is not None, args.netboxRestoreFile is not None,
            )
        ):
            parser.error('--reingest-pcaps cannot be combined with other control operations or aliases')
        if pyPlatform != PLATFORM_WINDOWS and (os.getuid() == 0 or os.geteuid() == 0 or getpass.getuser() == 'root'):
            parser.error('--reingest-pcaps must not run as root')
        if not IsDockerComposeFile(args.composeFile):
            parser.error('--reingest-pcaps requires a readable Docker Compose YAML file')
        yaml_reader = YAMLDynamic()
        with open(args.composeFile, 'r') as compose_stream:
            compose_config = yaml_reader.YAML(typ='safe', pure=True).load(compose_stream)
        pcap_root = LocalPathForContainerBindMount(
            'pcap-monitor', compose_config, '/pcap', GetMalcolmPath()
        )
        if not pcap_root:
            parser.error('Cannot resolve pcap-monitor /pcap bind mount from Compose')
        processed_dir = Path(pcap_root) / 'processed'
        upload_dir = Path(pcap_root) / 'upload'
        try:
            originals = find_processed_pcaps(processed_dir, upload_dir, args.reingestLimit)
            print(f"{'Apply' if args.reingestApply else 'Dry run'}: {len(originals)} PCAP(s) selected from {processed_dir}")
            for file_path in originals:
                print(f'  {file_path.name} ({file_path.stat().st_size} bytes)')
            if args.reingestApply:
                published = publish_processed_pcaps(originals, upload_dir)
                for new_path in published:
                    print(f'  queued: {new_path.name}')
                print(f'Queued {len(published)} copies. Original processed PCAPs remain untouched.')
            elif originals:
                print('No files changed. Add --reingest-apply to publish copies for processing.')
        except (OSError, ValueError) as error:
            parser.error(f'PCAP re-ingestion failed: {error}')
        return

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
            elif ScriptName == "transfer_certs":
                args.cmdTransferCerts = True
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

        runRequestedOperations()

if __name__ == '__main__':
    main()
    if coloramaImported:
        print(Style.RESET_ALL)
