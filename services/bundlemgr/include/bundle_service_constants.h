/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_SERVICE_CONSTANTS_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_SERVICE_CONSTANTS_H

#include <map>
#include <set>
#include <string>
#include <sys/stat.h>
#include <vector>
#include "appexecfwk_errors.h"

namespace OHOS {
namespace AppExecFwk {
namespace ServiceConstants {
constexpr const char* SO_PATH_PREFIX = "/data/app/el1/bundle/public/";
constexpr const char* RETAIL_MODE_KEY = "const.dfx.enable_retail";
constexpr const char* ASSETS_DIR = "assets";
constexpr const char* RESOURCES_INDEX = "resources.index";
constexpr int8_t INVALID_GID = -1;
constexpr int8_t BUNDLE_RDB_VERSION = 1;
constexpr const char* PATH_SEPARATOR = "/";
constexpr const char* UNDER_LINE = "_";
constexpr const char* LIBS = "libs/";
constexpr const char* AN = "an/";
constexpr const char* RES_FILE_PATH = "resources/resfile/";
constexpr const char* HNPS_FILE_PATH = "hnp_tmp_extract_dir/";
constexpr const char* HNPS = "hnp/";
constexpr const char* NPAPI_PLUGIN_PATH = "resources/rawfile/npapi_plugins/";
constexpr const char* NPAPI_PLUGIN_TARGET_BASE_PATH = "/storage/media/";
constexpr const char* NPAPI_PLUGIN_TARGET_DIR = "/local/files/Docs/Download/.mozilla/plugins/";
constexpr const char* DIR_EL1 = "el1";
constexpr const char* DIR_EL2 = "el2";
constexpr const char* DIR_EL3 = "el3";
constexpr const char* DIR_EL4 = "el4";
constexpr const char* DIR_EL5 = "el5";
const std::vector<std::string> BUNDLE_EL = {DIR_EL1, DIR_EL2, DIR_EL3, DIR_EL4};
const std::vector<std::string> FULL_BUNDLE_EL = {DIR_EL1, DIR_EL2, DIR_EL3, DIR_EL4, DIR_EL5};
constexpr const char* ARM_EABI = "armeabi";
constexpr const char* ARM_EABI_V7A = "armeabi-v7a";
constexpr const char* ARM64_V8A = "arm64-v8a";
constexpr const char* ARM64 = "arm64";
constexpr const char* X86 = "x86";
constexpr const char* X86_64 = "x86_64";
const std::map<std::string, std::string> ABI_MAP = {
    {ARM_EABI, "arm"},
    {ARM_EABI_V7A, "arm"},
    {ARM64_V8A, "arm64"},
    {X86, "x86"},
    {X86_64, "x86_64"},
};
constexpr const char* INSTALL_SOURCE_PREFIX = "+installSource:";
constexpr const char* CLONE_BUNDLE_PREFIX = "clone_";
constexpr const char* UNINSTALL_TMP_PREFIX = "=uninstall_tmp_";
constexpr const char* INSTALL_FILE_SUFFIX = ".hap";
constexpr const char* HSP_FILE_SUFFIX = ".hsp";
constexpr const char* APP_FILE_SUFFIX = ".app";
constexpr const char* QUICK_FIX_FILE_SUFFIX = ".hqf";
constexpr const char* CER_SUFFIX = ".cer";
constexpr const char* XML_FILE_SUFFIX = ".xml";
constexpr const char* BAP_SUFFIX = ".bap";
constexpr const char* BAP_DIR = "resources/rawfile/baseline_profile/";
const char FILE_SEPARATOR_CHAR = '/';
constexpr const char* CURRENT_DEVICE_ID = "PHONE-001";
constexpr const char* APP_INSTALL_PATH = "/data/app/el1/bundle";
constexpr const char* HAP_COPY_PATH = "/data/service/el1/public/bms/bundle_manager_service";
constexpr const char* ENTERPRISE_CERT_PATH = "/certificates/enterprise/";
// backup config json keys (backup_config.conf: the v2 object keys below, then the
// v3 marker-array envelope keys)
constexpr const char* BACKUP_VERSION_KEY = "version";
constexpr int32_t BACKUP_FORMAT_VERSION = 2;
constexpr const char* BACKUP_SHORTCUTS_KEY = "shortcuts";
constexpr const char* BACKUP_ENTERPRISE_CERTS_KEY = "enterpriseResignCerts";
constexpr const char* BACKUP_CERT_USER_ID_KEY = "userId";
constexpr const char* BACKUP_CERT_ALIAS_KEY = "certificateAlias";
constexpr const char* BACKUP_CERT_CONTENT_KEY = "certificateContent";
// v3 marker-array envelope: the file stays a JSON array so that a device without the
// v2 object reader (it only accepts an array) can still restore it. That device's
// FilterShortcutJson drops every element without a BUNDLE_NAME string key, i.e. the
// marker and the cert elements, while the shortcut elements pass through untouched.
// Each cert is wrapped as {"enterpriseResignCerts": {...}} (BACKUP_ENTERPRISE_CERTS_KEY).
constexpr const char* BACKUP_MARKER_VERSION_KEY = "__version__";
constexpr int32_t BACKUP_MARKER_FORMAT_VERSION = 3;
// Shortcut element keys: uppercase, byte-identical to the v1 generator output
// (GetAllTableDataToJson). An old FilterShortcutJson keys on BUNDLE_NAME, so the
// element shape must never drift from these names.
constexpr const char* BACKUP_SHORTCUT_ENTRY_BUNDLE_NAME_KEY = "BUNDLE_NAME";
constexpr const char* BACKUP_SHORTCUT_ENTRY_SHORTCUT_ID_KEY = "SHORTCUT_ID";
constexpr const char* BACKUP_SHORTCUT_ENTRY_USER_ID_KEY = "USER_ID";
constexpr const char* BACKUP_SHORTCUT_ENTRY_APP_INDEX_KEY = "APP_INDEX";
constexpr const char* BACKUP_SHORTCUT_ENTRY_INFO_KEY = "SHORTCUT_INFO";
constexpr const char* TMP_SUFFIX = "_tmp";
// The installd LinkDedupedSo step rotates a stale placeholder at the so link
// position to <position> + this marker + "." + an unpredictable token before
// calling musl, so a failed link can be restored by renaming the backup back;
// the token keeps a zip-carried entry from occupying the slot by name, and a
// leftover backup of an interrupted attempt stays an inert orphan until the
// directory-level cleanup. The parser rejects dedup manifest entries carrying
// the marker (an entry must never fall into another entry's backup name
// family). Keep the value in sync with the fixture generator
// (test/sceneProject/unittest/parse_bundle/dedup_so/gen_dedup_haps.py).
constexpr const char* DEDUP_SO_BACKUP_SUFFIX = ".bms_dedup_bak";
// The dedup manifest (dedupfiles.json) schema keys and bounds, single-sourced
// for the strict parser gate and the loose abi-prefix probe: a drift between
// the two validators silently turns every dedup install into a zero-match
// skip. Keep the values in sync with the fixture generator
// (test/sceneProject/unittest/parse_bundle/dedup_so/gen_dedup_haps.py).
constexpr const char* DEDUP_FILES_NAME = "dedupfiles.json";
constexpr const char* DEDUP_REMOVED_SO_FILES_KEY = "removedSoFiles";
constexpr const char* DEDUP_ORIGINAL_PATH_KEY = "originalPathInHap";
constexpr const char* DEDUP_ORIGINAL_SHA256_KEY = "originalSha256";
// The max allowed uncompressed manifest size (the legal peak is 65535 entries
// of ~200 bytes).
constexpr uint32_t MAX_DEDUP_FILES_SIZE = 16 * 1024 * 1024;
// The bracket nesting depth limit of the manifest (a legal manifest peaks at
// depth 3); the string-aware depth scan counts no bracket inside a quoted
// string.
constexpr int32_t MAX_DEDUP_FILES_DEPTH = 4;
// The max allowed removedSoFiles entry count.
constexpr size_t MAX_DEDUP_SO_FILES = 65535;
constexpr const char* BUNDLE_APP_DATA_BASE_DIR = "/data/app/";
constexpr const char* BASE = "/base/";
constexpr const char* CLONE = "clone";
constexpr const char* PLUS_SIGN = "+";
constexpr const char* MINUS_SIGN = "-";
constexpr const char* DOT_SIGN = ".";
constexpr const char* DATABASE = "/database/";
constexpr const char* SHAREFILES = "/sharefiles/";
constexpr const char* LOG = "/log/";
constexpr const char* HAPS = "/haps/";
constexpr const char* EXTENSION_DIR = "+extension-";
constexpr const char* FILE_SEPARATOR_LINE = "-";
constexpr const char* FILE_SEPARATOR_PLUS = "+";
constexpr const char* BUNDLE_MANAGER_SERVICE_PATH = "/data/service/el1/public/bms/bundle_manager_service";
// Root dir of the reconcile cache; runtime layout is "<root>/public/<bundleName>.cache"
// (v11: one shared copy per bundle, no per-user dimension; both levels 0700).
constexpr const char* BUNDLE_RECONCILE_CACHE_ROOT_DIR = "/data/service/el1/public/bms/bundle_cache";
constexpr const char* RECONCILE_CACHE_FILE_SUFFIX = ".cache";
constexpr const char* RECONCILE_CACHE_TMP_SUFFIX = ".tmp";
constexpr const char* ALLOW_OTA_NEW_INSTALL_WHITELIST_PATH =
    "/sys_prod/etc/app/allow_ota_new_install_whitelist.json";
constexpr const char* SANDBOX_DATA_PATH = "/data/storage/el2/base";
constexpr const char* APP_INSTALL_SANDBOX_PATH = "/data/bms_app_install";
constexpr const char* APP_CLONE_SANDBOX_PATH = "/data/bms_app_clone/";
constexpr const char* REAL_DATA_PATH = "/data/app/el2";
constexpr const char* DATA_GROUP_PATH = "/group/";
constexpr const char* STREAM_INSTALL_PATH = "stream_install";
constexpr const char* SECURITY_STREAM_INSTALL_PATH = "security_stream_install";
constexpr const char* QUICK_FIX_PATH = "quick_fix";
constexpr const char* SECURITY_QUICK_FIX_PATH = "security_quick_fix";
constexpr const char* BUNDLE_ASAN_LOG_DIR = "/data/local/app-logs";
constexpr const char* SCREEN_LOCK_FILE_DATA_PATH = "/data/app/el5";
constexpr const char* GALLERY_DOWNLOAD_PATH = "/app_install/";
constexpr const char* GALLERY_CLONE_PATH = "/app_clone/";
constexpr const char* UNINSTALLED_PRELOAD_PATH = "/uninstalled_preload/";
constexpr const char* UNINSTALLED_PRELOAD_FILE = "thirdPartyAppList.json";
constexpr const char* PRELOAD_APP_DIR = "/preload/app/";
constexpr const char* AG_CONFIG_FILE = "ag_config.json";
constexpr const char* UNINSTALL_PRELOAD_LIST = "uninstall_preload_list";
constexpr int NOT_EXIST_USERID = -5;
constexpr int PATH_MAX_SIZE = 4096;
constexpr int32_t API_VERSION_NINE = 9;
constexpr int32_t API_VERSION_TWELVE = 12;
constexpr int32_t API_VERSION_FIFTEEN = 15;
constexpr int32_t API_VERSION_MOD = 1000;
constexpr int32_t API_VERSION_MAX = 999;
constexpr int32_t BACKUP_DEFAULT_APP_KEY = -2;
// Intentionally parallel to Constants::MAX_ENTERPRISE_RESIGN_CERT_NUM in inner_api
// (bundle_constants.h); the two sides are kept in sync by unit test
// BmsEnterpriseCertBackupTest_ConstantsSync_0100.
constexpr int32_t MAX_ENTERPRISE_RESIGN_CERT_NUM = 10;
// native so
constexpr const char* ABI_DEFAULT = "default";
constexpr const char* ABI_SEPARATOR = ",";
constexpr const char* MODULE_NAME_SEPARATOR = ",";
constexpr const char* COMMA = ",";
constexpr uint8_t AOT_TRIGGER_IDLE = 0;
constexpr uint8_t AOT_TRIGGER_INSTALL = 1;
constexpr const char* AN_SUFFIX = ".an";
constexpr const char* AP_SUFFIX = ".ap";
constexpr const char* SYSTEM_LIB64 = "/system/lib64";
constexpr const char* PATCH_PATH = "patch_";
constexpr const char* HOT_RELOAD_PATH = "hotreload_";
constexpr const char* ABCS_TEMP_DIR_PATH = "abcs/temp/";
// uid and gid
constexpr int16_t MODE_BASE = 07777;
constexpr int32_t BMS_UID = 1000;
constexpr int32_t SHELL_UID = 2000;
constexpr int32_t BACKU_HOME_GID = 1089;
constexpr int32_t ACCOUNT_UID = 3058;
constexpr int32_t BMS_GID = 1000;
constexpr int32_t DATABASE_DIR_GID = 3012;
constexpr int32_t DFS_GID = 1009;
constexpr int32_t LOG_DIR_GID = 1007;
constexpr int32_t APP_INSTALL_GID = 2002;
constexpr int32_t COMPILER_SERVICE_GID = 5300;
constexpr int32_t PRINT_SERVICE_GID = 3823;
// first isntall time
constexpr int64_t DEFAULT_FIRST_INSTALL_TIME = 0;
constexpr int64_t PREINSTALL_FIRST_INSTALL_TIME = 1533657660000; // 2018-08-08 00:01:00
// permissions
constexpr const char* PERMISSION_INSTALL_ENTERPRISE_BUNDLE = "ohos.permission.INSTALL_ENTERPRISE_BUNDLE";
constexpr const char* PERMISSION_INSTALL_ENTERPRISE_NORMAL_BUNDLE = "ohos.permission.INSTALL_ENTERPRISE_NORMAL_BUNDLE";
constexpr const char* PERMISSION_INSTALL_ENTERPRISE_MDM_BUNDLE = "ohos.permission.INSTALL_ENTERPRISE_MDM_BUNDLE";
constexpr const char* PERMISSION_MANAGE_EDM_POLICY = "ohos.permission.MANAGE_EDM_POLICY";
// holders may install haps without enterprise resign cert verification
constexpr const char* PERMISSION_SKIP_ENTERPRISE_RESIGN_VERIFY = "ohos.permission.SKIP_ENTERPRISE_RESIGN_VERIFY";
constexpr const char* PERMISSION_INSTALL_INTERNALTESTING_BUNDLE = "ohos.permission.INSTALL_INTERNALTESTING_BUNDLE";
constexpr const char* PERMISSION_INSTALL_DEVELOPER_ID_BUNDLE = "ohos.permission.INSTALL_DEVELOPER_ID_BUNDLE";
// allows CLI tools to install debug-type bundles only
constexpr const char* PERMISSION_ALLOW_INSTALL_DEBUG_HAP = "ohos.permission.ALLOW_INSTALL_DEBUG_HAP";
constexpr const char* PERMISSION_MANAGE_DISPOSED_APP_STATUS = "ohos.permission.MANAGE_DISPOSED_APP_STATUS";
constexpr const char* PERMISSION_INSTALL_SELF_BUNDLE = "ohos.permission.INSTALL_SELF_BUNDLE";
constexpr const char* PERMISSION_UNINSTALL_BUNDLE = "ohos.permission.UNINSTALL_BUNDLE";
constexpr const char* PERMISSION_RECOVER_BUNDLE = "ohos.permission.RECOVER_BUNDLE";
constexpr const char* PERMISSION_GET_BUNDLE_RESOURCES = "ohos.permission.GET_BUNDLE_RESOURCES";
constexpr const char* PERMISSION_INSTALL_SANDBOX_BUNDLE = "ohos.permission.INSTALL_SANDBOX_BUNDLE";
constexpr const char* PERMISSION_UNINSTALL_SANDBOX_BUNDLE = "ohos.permission.UNINSTALL_SANDBOX_BUNDLE";
constexpr const char* PERMISSION_INSTALL_QUICK_FIX_BUNDLE = "ohos.permission.INSTALL_QUICK_FIX_BUNDLE";
constexpr const char* PERMISSION_UNINSTALL_QUICK_FIX_BUNDLE = "ohos.permission.UNINSTALL_QUICK_FIX_BUNDLE";
constexpr const char* PERMISSION_CHANGE_BUNDLE_UNINSTALL_STATE = "ohos.permission.CHANGE_BUNDLE_UNINSTALL_STATE";
constexpr const char* PERMISSION_PROTECT_SCREEN_LOCK_DATA = "ohos.permission.PROTECT_SCREEN_LOCK_DATA";
constexpr const char* PERMISSION_SUPPORT_PLUGIN = "ohos.permission.kernel.SUPPORT_PLUGIN";
constexpr const char* ALLOW_CROSS_APP_IPC_CAPABILITY_KEY = "ALLOW_CROSS_APP_IPC";
constexpr const char* APP_SERVICES_CAPABILITIES = "app-services-capabilities";
constexpr const char* IPC_GROUP_IDS_KEY = "ipcGroupIds";
// Same convention as dataGroupId: non-empty teamId + exactly 4 decimal digits, total length <= 1024.
constexpr uint32_t MAX_IPC_GROUP_IDS_COUNT = 150;
constexpr uint32_t IPC_GROUP_ID_DIGIT_SUFFIX_LEN = 4;
constexpr uint32_t IPC_GROUP_ID_MAX_LEN = 1024;
// System parameter to enable cross app IPC group feature.
constexpr const char* ENABLE_ACROSS_APP_IPC = "persist.bms.enable_across_app_ipc";
constexpr const char* PERMISSION_SUPPORT_NP_PLUGIN_FOR_WEB = "ohos.permission.SUPPORT_NP_PLUGIN_FOR_WEB";
constexpr const char* PERMISSION_MANAGE_STORAGE = "ohos.permission.atomicService.MANAGE_STORAGE";
constexpr const char* PERMISSION_MANAGE_AGING = "ohos.permission.atomicService.MANAGE_AGING";
constexpr const char* PERMISSION_SUPPORT_LOCAL_PLUGIN = "ohos.permission.kernel.SUPPORT_LOCAL_PLUGIN";
constexpr const char* PERMISSION_DEFAULT_WEB_BROWSER = "ohos.permission.DEFAULT_WEB_BROWSER";

constexpr const char* FLAG_HOME_INTENT_FROM_SYSTEM = "flag.home.intent.from.system";
constexpr const char* ACTION_VIEW_DATA = "ohos.want.action.viewData";
constexpr const char* FILE = "file";
constexpr const char* FILE_OPEN = "FileOpen";
// max number of haps under one direction
constexpr uint8_t MAX_HAP_NUMBER = 128;
constexpr int32_t MAX_PROFILE_BLOCK_LENGTH = 1 * 1024 * 1024;
constexpr const char* DATA_ABILITY_URI_PREFIX = "dataability://";
// appFeature
constexpr const char* HOS_SYSTEM_APP = "hos_system_app";
// rdb
constexpr const char* BUNDLE_RDB_NAME = "/bmsdb.db";
constexpr const char* BUNDLE_RDB_FLAG = "bmsdb";
constexpr const char* BUNDLE_RDB_BINLOG_PATH = "/data/service/el1/public/bms/bundle_manager_service/bmsdb.db_binlog";
constexpr const char* BUNDLE_RESOURCE_RDB_FLAG = "bundleResource";
constexpr const char* BUNDLE_RESOURCE_RDB_PATH = "/data/service/el1/public/bms/bundle_resources";
constexpr const char* BUNDLE_RESOURCE_BINLOG_PATH =
    "/data/service/el1/public/bms/bundle_resources/bundleResource.db_binlog";
constexpr const char* BUNDLE_RDB_BINLOG = "binlog";
// snapshot file suffixes used by rdb corruption salvage; the snapshot file is also the
// durable marker meaning "salvage recovery not committed yet"
constexpr const char* RDB_SNAPSHOT_SUFFIX = ".recover";
constexpr const char* RDB_SNAPSHOT_FAILED_SUFFIX = ".recover.failed";
// tmp file of an in-progress snapshot export, renamed to .recover on completion
constexpr const char* RDB_SNAPSHOT_TMP_SUFFIX = ".recover.tmp";
// bms_param table, shared by BmsParam and RdbDataManager salvage recovery
constexpr const char* BMS_PARAM_TABLE_NAME = "bms_param";
// the only tables that can be fully rebuilt by rescanning install dirs on
// boot (provision info is re-parsed from the installed hap packages); every
// other table in bmsdb can only be recovered from the salvage snapshot, so
// losing them must not trigger the (useless and slow) rescan
constexpr const char* INSTALLED_BUNDLE_TABLE = "installed_bundle";
constexpr const char* PREINSTALLED_BUNDLE_TABLE = "preinstalled_bundle";
constexpr const char* APP_PROVISION_INFO_TABLE = "app_provision_info";
// dbRebuildMark value written when salvaged data may be incomplete; must match the mark
// checked by BMSEventHandler::IsRebuildInterrupted to force a rebuild from install dirs
constexpr const char* DB_REBUILD_MARK = "dbRebuildMark";
constexpr const char* DB_REBUILD_MARK_DOING = "doing";
constexpr const char* ACCESS_TOKEN_MIGRATION_DONE_MARK = "accessTokenMigrationDone";
constexpr const char* ACCESS_TOKEN_MIGRATION_DONE_VALUE = "true";
// column names of the generic KEY/VALUE tables created when no createTableSql
// is configured; shared by the RdbDataManager data operations, the salvage
// recovery mark and both fallback table creations
constexpr const char* BMS_KEY = "KEY";
constexpr const char* BMS_VALUE = "VALUE";

// thread pool
constexpr const char* RELATIVE_PATH = "../";
constexpr const char* RELATIVE_PATH_NAME = "..";
// app detail ability
constexpr const char* APP_DETAIL_ABILITY = "AppDetailAbility";
// overlay installation
constexpr int32_t DEFAULT_OVERLAY_ENABLE_STATUS = 1;
constexpr int32_t DEFAULT_OVERLAY_DISABLE_STATUS = 0;
constexpr int32_t OVERLAY_MINIMUM_PRIORITY = 1;
// ark compile mode
constexpr const char* COMPILE_PARTIAL = "partial";
constexpr const char* COMPILE_FULL = "full";
constexpr const char* HAP_ARK_CACHE_PATH = "/data/app/el1/public/aot_compiler/ark_cache/";
constexpr const char* FOR_ALL_APP_DIR = "/data/service/el1/public/for-all-app/";
constexpr uint16_t SYSTEM_UID = 1000;

constexpr int32_t SYSTEM_OPTIMIZE_MODE = (S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH);
constexpr const char* ARK_STARTUP_CACHE_DIR = "/ark_startup_cache/";
constexpr const char* SYSTEM_OPTIMIZE_PATH = "/data/app/el1/%/system_optimize/";
// configuration of app startup list
constexpr const char* APP_STARTUP_CACHE_CONG = "/system/etc/ark/app_startup_snapshot.json";
// code signature
constexpr const char* CODE_SIGNATURE_FILE_SUFFIX = ".sig";
constexpr const char* CODE_SIGNATURE_HAP = "Hap";
constexpr const char* SIGNATURE_FILE_PATH = "signature_files";
constexpr const char* SECURITY_SIGNATURE_FILE_PATH = "security_signature_files";
//pgo file
constexpr const char* PGO_FILE_SUFFIX = ".ap";
// system param
constexpr const char* ALLOW_ENTERPRISE_BUNDLE = "const.bms.allowenterprisebundle";
constexpr const char* IS_ENTERPRISE_DEVICE = "const.edm.is_enterprise_device";
constexpr const char* DEVELOPERMODE_STATE = "const.security.developermode.state";
constexpr const char* BMS_DATA_PRELOAD = "persist.bms.data.preload";
constexpr const char* IS_SUPPORT_PLUGIN = "const.bms.support_plugin";
constexpr const char* IS_SUPPORT_LOCAL_PLUGIN = "const.bms.support_local_plugin";
constexpr const char* IS_DRIVER_FOR_ALL_USERS = "const.bms.driverForAllUsers";
constexpr const char* HYBRID_SPAWN_ENABLE = "persist.appspawn.hybridspawn.enable";
constexpr const char* HYBRID_SPAWN_UNIFIED = "persist.appspawn.hybridspawn.unified";
constexpr const char* IS_APP_CLONE_DISABLE = "persist.edm.app_clone_disable";
constexpr const char* ENTERPRISE_SPACE_ENABLE = "persist.space_mgr_service.enterprise_space_enable";
constexpr const char* ENTERPRISE_SPACE_USER_ID_LIST = "persist.space_mgr_service.enterprise_workspace_userid_list";
constexpr const char* RELABEL_PARAM = "persist.bms.test.relabel";
constexpr const char* BMS_RELABEL_PARAM = "const.bms.relabel";
constexpr const char* BMS_SCAN_APP_DATA_PARAM = "const.bms.scan_app_data";
// persistable; set to "1" by access_token service when its permission db is abnormal, and reset to
// "0" by access_token service through ResetDatabaseRecoveryStatus after BMS restores hap tokens on boot
constexpr const char* ACCESS_TOKEN_DB_ERROR_PARAM = "persist.accesstoken.permission.dberror";
constexpr const char* SCAN_APP_DATA_TEST_PARAM = "persist.bms.test.scan_app_data";
constexpr const char* BMS_SCAN_FILE_CATEGORY_PARAM = "const.bms.scan_file_category";
constexpr const char* SCAN_FILE_CATEGORY_TEST_PARAM = "persist.bms.test.scan_file_category";
constexpr const char* SCAN_DIR_SIZES_FAIL_TEST_PARAM = "persist.bms.test.scan_dir_sizes_fail";
constexpr const char* LARGE_FILES_REPORT_COOLDOWN_TEST_PARAM = "persist.bms.test.large_files_report_cooldown";
constexpr const char* BMS_SCAN_BUNDLE_STATS_PARAM = "const.bms.scan_bundle_stats";
constexpr const char* BMS_TEST_STATS_CACHE_DISABLED_PARAM = "persist.bms.test.stats_cache_disabled";
constexpr const char* BMS_TEST_STATS_SCAN_COOLDOWN_DISABLED_PARAM = "persist.bms.test.stats_scan_cooldown_disabled";
constexpr const char* BMS_TEST_SHARED_UID_PARAM = "persist.bms.test.shared_uid";
constexpr const char* HAP_BIN_INSTALL_ENABLE = "const.bms.bin_install";
constexpr const char* KEEP_DATA_PRELOAD_HAP = "const.vendor.atcmd.cust_preload_flag";
constexpr const char* ENABLE_HMOS_SERVICE_BROKER = "persist.hmos_fusion_mgr.ctl.support_hmos";
constexpr const char* ENABLE_FUSION = "persist.win_service_broker.ctl.bms_vm_enable";
constexpr const char* ENABLE_VM = "persist.linux_fusion_service.ctl.bms_vm_enable";
constexpr const char* IS_OVERSEA = "const.cust.is_oversea";
//extResource
constexpr const char* EXT_RESOURCE_FILE_PATH = "ext_resource";
// hmdfs and sharefs config
constexpr const char* HMDFS_CONFIG_PATH = "/config/hmdfs/";
constexpr const char* SHAREFS_CONFIG_PATH = "/config/sharefs/";
constexpr const char* HMDFS_ACCOUNT_DATA_PATH = "/data/service/el2/%/hmdfs/account/data/";
constexpr const char* SYSTEM_SERVICE_DIR = "/data/service/el1/public";
constexpr const char* SYSTEM_UI_BUNDLE_NAME = "com.ohos.systemui";
constexpr const char* LAUNCHER_BUNDLE_NAME = "com.ohos.launcher";
// clone application
constexpr int32_t CLONE_APP_INDEX_MIN = 1;
constexpr int32_t CLONE_APP_INDEX_MAX = 5;
constexpr const char* CLONE_PREFIX = "+clone-";
constexpr const char* BMS_PARA_CLONE_IS_KEEP_DATA = "ohos.bms.param.clone.isKeepData";
// dual mode (PC/PAD) application
constexpr int32_t DUAL_MODE_CLONE_APP_INDEX = 10000;
// Dual-mode params: persist.sceneboard.ispcmode (bool: true=2in1/false=tablet, current mode),
// const.sceneboard.mainmode (int: 0=tablet/1=2in1, main mode). Missing/unreadable/illegal -> non-dual-mode device.
constexpr const char* DUAL_MODE_ISPCMODE_PARAM_KEY = "persist.sceneboard.ispcmode";
constexpr const char* DUAL_MODE_MAINMODE_PARAM_KEY = "const.sceneboard.mainmode";
constexpr int32_t DUAL_MODE_VALUE_INVALID = -1;  // param not exist / read failed / value illegal
constexpr int32_t DUAL_MODE_VALUE_TABLET = 0;
constexpr int32_t DUAL_MODE_VALUE_2IN1 = 1;
// Dual-mode device mode distribution policy set persisted in bms_param as canonical CSV
// (ascending unique DeviceModeDistributionPolicy values joined by ",", e.g. "1,2,3,4,5,6,7,8").
constexpr const char* DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY =
    "DualModeDeviceModeDistributionPolicies";
// System parameter configuring the per-mode DEFAULT policy CSVs of a dual-mode device, in the
// format "pcmode:0,1,3,4,5,6,7,8;padmode:0,2,3,4,5,6,7,8;" (pcmode=2in1, padmode=tablet).
// When the key above was never persisted, the current system mode's CSV is seeded from this
// parameter as the default value of DualModeDeviceModeDistributionPolicies.
constexpr const char* DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICY_PARAM =
    "const.bms.devicemodedistributionpolicy";
constexpr const char* BMS_TRUE = "true";
// user isolate installation: capability-gate switch (bool value "true"/"false"). Default
// "false" = the device does not support isolation; the per-request intent gate is the
// InstallParam marker (InstallParam::USER_ISOLATE_INSTALL_KEY). Read directly on each call,
// no cache/watcher. "const." prefix: build-time capability defined by the product parameter
// file (.para), read-only at runtime; an absent parameter keeps the default "false"
// (fail-closed). Named const.bms.supportBundleIsolation.
constexpr const char* PARAM_BUNDLE_ISOLATION = "const.bms.supportBundleIsolation";
// user-record key layout: "u" + <decimal userId> + "+" + <bundleName>, e.g. "u100+com.example.x".
// Never collides with a legal bundleName (letter-first, "+" outside the charset - see
// CheckBundleNameIsValid) and is distinguishable from dual-mode keys ("+clone-...": first char).
constexpr const char* USER_RECORD_KEY_PREFIX = "u";
constexpr const char* USER_RECORD_KEY_SEPARATOR = "+";
// cli sandbox application
constexpr int32_t CLI_SANDBOX_APP_INDEX_MIN = 2000;
constexpr int32_t CLI_SANDBOX_APP_INDEX_MAX = 3000;
constexpr int32_t CLI_SANDBOX_MAX_COUNT_PER_CREATOR = 5;
// shader
constexpr const char* CLOUD_SHADER_OWNER = "const.appgallery.shaderowner.bundlename";

// new shader
constexpr int16_t NEW_SHADER_CACHE_MODE = 02771;
constexpr int16_t NEW_SHADER_CACHE_GID = 3099;

constexpr const char* NEW_CLOUD_SHADER_PATH = "/data/app/el1/public/shader_cache/cloud/";

// shader cache dir in /system_optimize
constexpr const char* SHADER_CACHE_SUBDIR = "/shader_cache/";

// account constraint
constexpr const char* CONSTRAINT_APPS_INSTALL = "constraint.bundles.install";
// allow multi icon bundle
const std::set<std::string> ALLOW_MULTI_ICON_BUNDLE = {
    "com.ohos.contacts"
};
constexpr const char* CALLER_NAME_BMS = "bms";
// allow singleton change
const std::set<std::string> SINGLETON_WHITE_LIST = {
    "com.ohos.formrenderservice",
    "com.ohos.sceneboard",
    "com.ohos.callui",
    "com.ohos.mms",
    "com.ohos.FusionSearch"
};
// group
constexpr int16_t DATA_GROUP_DIR_MODE = 02770;
//install source
constexpr const char* INSTALL_SOURCE_PREINSTALL = "pre-installed";
constexpr const char* INSTALL_SOURCE_OTA = "ota";
constexpr const char* INSTALL_SOURCE_RECOVERY = "recovery";

// bundle update
constexpr const char* BUNDLE_NEW_CODE_DIR = "+new-";
constexpr const char* BUNDLE_OLD_CODE_DIR = "+old-";
constexpr const char* BUNDLE_TEMP_CODE_DIR = "+temp-";

//ability start window
constexpr const char* PROFILE_PATH = "resources/base/profile/";
constexpr const char* PROFILE_PREFIX = "$profile:";
constexpr const char* JSON_SUFFIX = ".json";

// app temp path
constexpr const char* BMS_APP_TEMP_PATH = "/data/service/el1/public/bms/bundle_manager_service/app_temp";
constexpr const char* BMS_APP_COPY_TEMP_PATH = "/data/service/el1/public/bms/bundle_manager_service/app_copy_temp";

// time
constexpr const char* BMS_SYSTEM_TIME_FOR_SHORTCUT = "SystemTimeForShortcut";

constexpr const char* PRODUCT_SUFFIX = "/etc/app";
constexpr const char* DEFAULT_DATA_PRE_BUNDLE_DIR = "/app_list.json";
constexpr const char* DATA_PRELOAD_APP = "/data/preload/app/";

//ota update permissions for not updated application, only updated once
constexpr const char* UPDATE_PERMISSIONS_FLAG = "updatePermissionsFlag";
constexpr const char* UPDATE_PERMISSIONS_FLAG_UPDATED = "updated";

const std::set<std::string> OTA_NEW_INSTALL_BUNDLE_NAME_LIST = {};

constexpr const char* EXT_PROFILE = "ext_profile";
constexpr const char* ENTERPRISE_MANIFEST = "ohos.bms.param.enterpriseManifest";
constexpr const char* MANIFEST_JSON = "manifest.json";
constexpr const char* CLOUD_PROFILE_PATH = "resources/base/profile/cloudkit_config.json";
constexpr const char* META_KEEP_TOKEN_ID_KEY = "ohos.fileshare.supportPreservePersistentPermission";
// for install param
constexpr const char* BMS_PARA_INSTALL_BUNDLE_NAME = "ohos.bms.param.installBundleName";
// for install downgrade
constexpr const char* BMS_PARA_INSTALL_ALLOW_DOWNGRADE = "ohos.bms.param.installAllowDowngrade";
// internal only: set by BMS at the install IPC entry after the skip permission check;
// always erased from caller-supplied parcels first, so it can never be forged
constexpr const char* BMS_PARA_SKIP_ENTERPRISE_RESIGN_VERIFY = "ohos.bms.param.skipEnterpriseResignVerify";
// for original install source
constexpr const char* BMS_PARA_ORIGINAL_INSTALL_SOURCE = "ohos.bms.param.originalInstallSource";

constexpr const char* BMS_PARA_INSTALL_GRANT_PERMISSION = "ohos.bms.param.installAddPermission";

//plugin file path
constexpr const char* PLUGIN_FILE_PATH = "+plugins";

//skill path
constexpr const char* SKILL_DIR = "skills";
constexpr const char* LEGACY_SKILL_BASE_DIR = "/data/app/el1/skills";
// Module dir/file suffix used while updating an existing skill module (must match BMS and installd).
// Do not reuse TMP_SUFFIX ("_tmp") different value and semantics.
constexpr const char* SKILL_TEMP_PATH = "+temp";

// enterprise re sign cert
constexpr const char* DELETE_CERT_PREFIX = ".deleteCer";

// apl level
constexpr const char* APL_NORMAL = "normal";

// no report for expected errcode
const std::set<int32_t> EXPECTED_ERROR = {
    // install app in black list
    ERR_APPEXECFWK_INSTALL_APP_IN_BLACK_LIST,
    // private space black list
    ERR_APPEXECFWK_INSTALL_APP_IN_PRIVATE_SPACE_BLACK_LIST,
    // pc sub user black list
    ERR_APPEXECFWK_INSTALL_APP_IN_SUB_USER_BLACK_LIST,
    // install third party bundle not allowed in bopd mode
    ERR_APPEXECFWK_INSTALL_BOPD_MODE_DISABLED,
    ERR_APPEXECFWK_INSTALL_FAILED_AND_RESTORE_TO_PREINSTALLED,
    ERR_APPEXECFWK_CLONE_INSTALL_APP_INDEX_EXISTED,
    ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_EXISTED,
    ERR_APPEXECFWK_UNINSTALL_STATE_NOT_ALLOW,
    ERR_APPEXECFWK_UNINSTALL_CONTROLLED,
    // no singleton app can not install on u0
    ERR_APPEXECFWK_INSTALL_ZERO_USER_WITH_NO_SINGLETON,
    // errcode for u1
    ERR_APPEXECFWK_INSTALL_U1ENABLE_CAN_ONLY_INSTALL_IN_U1_WITH_NOT_SINGLETON,
    ERR_APPEXECFWK_INSTALL_U1_ENABLE_NOT_SUPPORT_APP_SERVICE_AND_SHARED_BUNDLE,
    ERR_APPEXECFWK_INSTALL_BUNDLE_CAN_NOT_BOTH_EXISTED_IN_U1_AND_OTHER_USERS,
    ERR_APPEXECFWK_INSTALL_U1_ENABLE_NOT_SAME_IN_ALL_BUNDLE_INFOS,

    ERR_APPEXECFWK_INSTALL_ENTRY_ALREADY_EXIST,
    ERR_APPEXECFWK_INSTALL_ALREADY_EXIST,
    ERR_APPEXECFWK_INSTALL_RELEASETYPE_NOT_SAME,
    ERR_APPEXECFWK_INSTALL_VERSION_NOT_COMPATIBLE,
    ERR_APPEXECFWK_INSTALL_APP_PROVISION_TYPE_NOT_SAME,
    ERR_APPEXECFWK_INSTALL_INVALID_NUMBER_OF_ENTRY_HAP,
    ERR_APPEXECFWK_INSTALL_SINGLETON_INCOMPATIBLE,
    ERR_APPEXECFWK_INSTALL_SHARE_APP_LIBRARY_NOT_ALLOWED,
    ERR_APPEXECFWK_INSTALL_SELF_UPDATE_NOT_MDM,
    ERR_APPEXECFWK_INSTALL_DEBUG_BUNDLE_NOT_ALLOWED,
    // uninstall
    ERR_APPEXECFWK_UNINSTALL_AND_RECOVER_NOT_PREINSTALLED_BUNDLE,
    // clone install and unisntall
    ERR_APPEXECFWK_CLONE_INSTALL_USER_NOT_EXIST,
    ERR_APPEXECFWK_CLONE_INSTALL_NOT_INSTALLED_AT_SPECIFIED_USERID,
    ERR_APPEXECFWK_CLONE_INSTALL_APP_INDEX_EXISTED,
    ERR_APPEXECFWK_CLONE_INSTALL_APP_INDEX_EXCEED_MAX_NUMBER,
    ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_BUNDLE_NAME,
    ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_APP_INDEX,
    ERR_APPEXECFWK_CLONE_UNINSTALL_USER_NOT_EXIST,
    ERR_APPEXECFWK_CLONE_UNINSTALL_APP_NOT_EXISTED,
    ERR_APPEXECFWK_CLONE_UNINSTALL_NOT_INSTALLED_AT_SPECIFIED_USERID,
    ERR_APPEXECFWK_CLONE_UNINSTALL_APP_NOT_CLONED,
    // the origin application is enterprise, not allow to install here
    ERR_APPEXECFWK_INSTALL_EXISTED_ENTERPRISE_BUNDLE_NOT_ALLOWED,
    // Only edc can force uninstall
    ERR_APPEXECFWK_INSTALL_PREINSTALL_BUNDLE_ONLY_ALLOW_FORCE_UNINSTALLED_BY_EDC,
    // ark startup cache error
    ERR_APPEXECFWK_ARK_STARTUP_CACHE_ONLY_ALLOW_CREATE_APP_OR_ATOMIC,
    ERR_APPEXECFWK_ARK_STARTUP_CACHE_ONLY_ALLOW_CREATE_IN_WHITE_LIST,
};

enum StopReason {
    NONE,
    BUSY,
    UPDATE,
    DELETE,
};
}  // namespace ServiceConstants
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_SERVICE_CONSTANTS_H
