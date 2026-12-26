/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#ifndef FOUNDATION_DEFAULT_APPLICATION_FRAMEWORK_DEFAULT_APP_RDB
#define FOUNDATION_DEFAULT_APPLICATION_FRAMEWORK_DEFAULT_APP_RDB

#include "default_app_db_interface.h"
#include "rdb_data_manager.h"

namespace OHOS {
namespace AppExecFwk {
class DefaultAppRdb final :
    public IDefaultAppDb,
    public std::enable_shared_from_this<DefaultAppRdb> {
public:
    DefaultAppRdb();
    ~DefaultAppRdb();
    bool GetDefaultApplicationInfos(int32_t userId, std::map<std::string, Element>& infos) override;
    bool GetDefaultApplicationInfo(int32_t userId, const std::string& type, Element& element) override;
    bool SetDefaultApplicationInfos(int32_t userId, const std::map<std::string, Element>& infos) override;
    bool SetDefaultApplicationInfo(int32_t userId, const std::string& type, const Element& element) override;
    bool DeleteDefaultApplicationInfos(int32_t userId) override;
    bool DeleteDefaultApplicationInfo(int32_t userId, const std::string& type) override;
    void RegisterDeathListener() override;
    void UnRegisterDeathListener() override;
    void GetPresetInfosFromJson(std::map<std::string, Element>& primaryInfos,
        std::map<std::string, Element>& backupInfos) override;

private:
    bool ParseConfig(const std::string& relativePath, DefaultAppData& defaultAppData);
    void LoadDefaultApplicationConfig();
    void LoadBackUpDefaultApplicationConfig();
    void ConvertMimeTypeToUtd();
    bool GetDataFromDb(int32_t userId, std::map<std::string, Element>& infos);
    bool SaveDataToDb(int32_t userId, const std::map<std::string, Element>& infos);
    bool DeleteDataFromDb(int32_t userId);

    std::shared_ptr<RdbDataManager> rdbDataManager_;
};
} // namespace AppExecFwk
} // namespace OHOS
#endif // FOUNDATION_DEFAULT_APPLICATION_FRAMEWORK_DEFAULT_APP_RDB
