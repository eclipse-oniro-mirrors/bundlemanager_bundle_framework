/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

/**
 * @file
 * @kit AbilityKit
 */

import { AsyncCallback, BusinessError } from '@ohos.base';
import { BundleInfo } from 'bundleManager.BundleInfo';
import { ElementName } from 'bundleManager.ElementName';
import { AbilityInfo } from 'bundleManager.AbilityInfo';

export default namespace defaultAppManager {

  loadLibraryWithPermissionCheck("ani_default_app_manager.z", "@ohos.bundle.defaultAppManager");

  const EMPTY_USER_ID: int = -500;

  export enum ApplicationType {
    BROWSER = 'Web Browser',
    IMAGE = 'Image Gallery',
    AUDIO = 'Audio Player',
    VIDEO = 'Video Player',
    PDF = 'PDF Viewer',
    WORD = 'Word Viewer',
    EXCEL = 'Excel Viewer',
    PPT = 'PPT Viewer',
    EMAIL = 'Email',
    TEXT = 'Text Viewer',
    ARCHIVE = 'Archive Viewer'
  }

  native function isDefaultApplicationNative(type: string, isSync: boolean): boolean;
  native function getDefaultApplicationNative(type: string, userId: int, isSync: boolean): BundleInfo;
  native function getDefaultApplicationCandidatesNative(type: string, abilityFlags: int, userId: int): Array<AbilityInfo>;
  native function getPresetDefaultApplicationsNative(appType: string, hasAppType: boolean): Map<ApplicationType, BundleInfo>;
  native function setDefaultApplicationNative(type: string, elementName: ElementName, userId: int, isSync: boolean): void;
  native function resetDefaultApplicationNative(type: string, userId: int, isSync: boolean): void;
  native function setDefaultApplicationForAppCloneNative(type: string, elementName: ElementName, appIndex: int,
    userId: int): void;

  function isDefaultApplication(type: string, callback: AsyncCallback<boolean>): void {
    let cb = (): boolean => {
      return isDefaultApplicationNative(type, false);
    };
    let p1 = taskpool.execute(cb);
    p1.then((e: Any) => {
      let result: boolean = e as boolean;
      callback(null, result);
    }, (err: Error): void => {
      callback(err as BusinessError, undefined);
    });

  }

  function isDefaultApplication(type: string): Promise<boolean> {
    let p = new Promise<boolean>((resolve: (isDefaultApp: boolean) => void, reject: (error: BusinessError) => void) => {
      let cb = (): boolean => {
        return isDefaultApplicationNative(type, false);
      };
      let p1 = taskpool.execute(cb);
      p1.then((e: Any) => {
        let result: boolean = e as boolean;
        resolve(result);
      }, (err: Error): void => {
        reject(err as BusinessError);
      });
    }
    );
    return p;
  }

  function isDefaultApplicationSync(type: string): boolean {
    return isDefaultApplicationNative(type, true);
  }

  function getDefaultApplication(type: string, userId: int, callback: AsyncCallback<BundleInfo>): void {
    let cb = (): BundleInfo => {
      return getDefaultApplicationNative(type, userId, false);
    };
    let p1 = taskpool.execute(cb);
    p1.then((e: Any) => {
      let result: BundleInfo = e as BundleInfo;
      callback(null, result);
    }, (err: Error): void => {
      callback(err as BusinessError, undefined);
    });
  }

  function getDefaultApplication(type: string, callback: AsyncCallback<BundleInfo>): void {
    let cb = (): BundleInfo => {
      return getDefaultApplicationNative(type, EMPTY_USER_ID, false);
    };
    let p1 = taskpool.execute(cb);
    p1.then((e: Any) => {
      let result: BundleInfo = e as BundleInfo;
      callback(null, result);
    }, (err: Error): void => {
      callback(err as BusinessError, undefined);
    });
  }

  function getDefaultApplication(type: string, userId?: int): Promise<BundleInfo> {
    let userIdInfo: int = userId ?? EMPTY_USER_ID;
    let p = new Promise<BundleInfo>((resolve: (bundleInfo: BundleInfo) => void, reject: (error: BusinessError) => void) => {
      let cb = (): BundleInfo => {
        return getDefaultApplicationNative(type, userIdInfo, false);
      };
      let p1 = taskpool.execute(cb);
      p1.then((e: Any) => {
        let result: BundleInfo = e as BundleInfo;
        resolve(result);
      }, (err: Error): void => {
        reject(err as BusinessError);
      });
    });
    return p;
  }

  function getDefaultApplicationSync(type: string, userId?: int): BundleInfo {
    let userIdInfo: int = userId ?? EMPTY_USER_ID;
    return getDefaultApplicationNative(type, userIdInfo, true);
  }

  function getDefaultApplicationCandidates(type: ApplicationType, abilityFlags: int, userId?: int): Promise<Array<AbilityInfo>> {
    let userIdInfo: int = userId ?? EMPTY_USER_ID;
    let p = new Promise<Array<AbilityInfo>>(
      (resolve: (abilityInfos: Array<AbilityInfo>) => void, reject: (error: BusinessError) => void) => {
      let cb = (): Array<AbilityInfo> => {
        return getDefaultApplicationCandidatesNative(type, abilityFlags, userIdInfo);
      };
      let p1 = taskpool.execute(cb);
      p1.then((e: Any) => {
        let result: Array<AbilityInfo> = e as Array<AbilityInfo>;
        resolve(result);
      }, (err: Error): void => {
        reject(err as BusinessError);
      });
    });
    return p;
  }

  function getPresetDefaultApplications(appType?: ApplicationType): Promise<Map<ApplicationType, BundleInfo>> {
    let appTypeInfo: string = "";
    if (appType !== undefined) {
      appTypeInfo = appType;
    }
    let hasAppType: boolean = appType !== undefined;
    let p = new Promise<Map<ApplicationType, BundleInfo>>(
      (resolve: (bundleInfos: Map<ApplicationType, BundleInfo>) => void, reject: (error: BusinessError) => void) => {
      let cb = (): Map<ApplicationType, BundleInfo> => {
        return getPresetDefaultApplicationsNative(appTypeInfo, hasAppType);
      };
      let p1 = taskpool.execute(cb);
      p1.then((e: Any) => {
        let result: Map<ApplicationType, BundleInfo> = e as Map<ApplicationType, BundleInfo>;
        resolve(result);
      }, (err: Error): void => {
        reject(err as BusinessError);
      });
    });
    return p;
  }

  function setDefaultApplication(type: string, elementName: ElementName, userId: int, callback: AsyncCallback<void>): void {
    let cb = (): void => {
      return setDefaultApplicationNative(type, elementName, userId, false);
    };
    let p1 = taskpool.execute(cb);
    p1.then(() => {
      callback(null, undefined);
    }, (err: Error): void => {
      callback(err as BusinessError, undefined);
    });
  }

  function setDefaultApplication(type: string, elementName: ElementName, callback: AsyncCallback<void>): void {
    let cb = (): void => {
      return setDefaultApplicationNative(type, elementName, EMPTY_USER_ID, false);
    };
    let p1 = taskpool.execute(cb);
    p1.then(() => {
      callback(null, undefined);
    }, (err: Error): void => {
      callback(err as BusinessError, undefined);
    });
  }

  function setDefaultApplication(type: string, elementName: ElementName, userId?: int): Promise<void> {
    let userIdInfo: int = userId ?? EMPTY_USER_ID;
    let p = new Promise<void>((resolve: (v: PromiseLike<void>) => void, reject: (error: BusinessError) => void) : void => {
      let cb = (): void => {
        return setDefaultApplicationNative(type, elementName, userIdInfo, false);
      };
      let p1 = taskpool.execute(cb);
      p1.then((): void => {
        resolve(Promise.resolve());
      }, (err: Error): void => {
        reject(err as BusinessError);
      });
    }
    );
    return p;
  }

  function setDefaultApplicationSync(type: string, elementName: ElementName, userId?: int): void {
    let userIdInfo: int = userId ?? EMPTY_USER_ID;
    return setDefaultApplicationNative(type, elementName, userIdInfo, true);
  }

  function resetDefaultApplication(type: string, userId: int, callback: AsyncCallback<void>): void {
    let cb = (): void => {
      return resetDefaultApplicationNative(type, userId, false);
    };
    let p1 = taskpool.execute(cb);
    p1.then(() => {
      callback(null, undefined);
    }, (err: Error): void => {
      callback(err as BusinessError, undefined);
    });
  }

  function resetDefaultApplication(type: string, callback: AsyncCallback<void>): void {
    let cb = (): void => {
      return resetDefaultApplicationNative(type, EMPTY_USER_ID, false);
    };
    let p1 = taskpool.execute(cb);
    p1.then(() => {
      callback(null, undefined);
    }, (err: Error): void => {
      callback(err as BusinessError, undefined);
    });
  }

  function resetDefaultApplication(type: string, userId?: int): Promise<void> {
    let userIdInfo: int = userId ?? EMPTY_USER_ID;
    let p = new Promise<void>((resolve: (v: PromiseLike<void>) => void, reject: (error: BusinessError) => void) : void => {
      let cb = (): void => {
        return resetDefaultApplicationNative(type, userIdInfo, false);
      };
      let p1 = taskpool.execute(cb);
      p1.then((): void => {
        resolve(Promise.resolve());
      }, (err: Error): void => {
        reject(err as BusinessError);
      });
    }
    );
    return p;
  }

  function resetDefaultApplicationSync(type: string, userId?: int): void {
    let userIdInfo: int = userId ?? EMPTY_USER_ID;
    return resetDefaultApplicationNative(type, userIdInfo, true);
  }
  
  function setDefaultApplicationForAppClone(type: string, elementName: ElementName, appIndex: int, userId?: int): 
  void {
    let userIdInfo: int = userId ?? EMPTY_USER_ID;
    return setDefaultApplicationForAppCloneNative(type, elementName, appIndex, userIdInfo);
  }
}
