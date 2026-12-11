import type { WindowConfig } from '../types';
import { generateUserAgentByKernel } from './user-agent-generator';
import {
  generateRandomMaxTouchPoints,
  generateDeviceName,
  generateMacAddress,
  generateDeviceProfile,
  generateFontListConfig,
} from './fingerprint-generator';

/**
 * 获取默认窗口配置
 */
export function getDefaultWindowConfig(): WindowConfig {
  const defaultSystem = 'Windows';
  const defaultKernel = 'Chrome';
  // 不传递版本号，让 UA 生成器自动随机生成
  // 这样每次创建新窗口时都会生成不同的 UA

  // 生成关联的 WebGL vendor 和 renderer
  // GPU / 核心数 / 内存 / 分辨率 / 缩放比例来自同一套自洽的设备画像
  const profile = generateDeviceProfile();

  return {
    windowInfo: {
      name: '',
      system: defaultSystem,
      kernel: defaultKernel,
      kernelId: '',
      userAgent: generateUserAgentByKernel(defaultSystem, defaultKernel),
      platformVersion: profile.platformVersion,
      searchEngine: 'Google',
      proxySourceMode: 'remote',
      proxyUuids: [],
      localProxyNodeNames: [],
      accountUuids: [],
      urls: [],
      cookies: [],
      description: '',
    },
    basicSettings: {
      language: 'ip',
      interfaceLanguage: 'ip',
      timezone: 'ip',
      geolocationPrompt: 'allow',
      geolocation: 'ip',
      sound: true,
      images: true,
      video: true,
      windowSize: 'custom',
      windowWidth: 1000,
      windowHeight: 1000,
      windowPosition: 'top-left',
    },
    advancedFingerprintSettings: {
      resolution: profile.resolution,
      colorDepth: 24,
      devicePixelRatio: profile.devicePixelRatio,
      maxTouchPoints: generateRandomMaxTouchPoints(),
      fontFingerprint: 'random',
      fontList: generateFontListConfig(
        'random',
        defaultSystem,
        false,
        profile.platformVersion !== '10.0.0',
      ),
      webrtc: 'disable',
      webglImage: 'random',
      webglInfo: 'random',
      webglVendor: profile.vendor,
      webglRenderer: profile.renderer,
      webgpu: 'webgl-match',
      canvas: 'random',
      audioContext: 'random',
      speechVoices: 'random',
      // Chrome 默认不发送 DNT；开启它只有极少数用户，本身就是指纹特征
      doNotTrack: false,
      clientRects: 'random',
      mediaDevices: 'random',
    },
    deviceSettings: {
      deviceName: generateDeviceName(),
      deviceNameRandom: true,
      macAddress: generateMacAddress(),
      macAddressMode: 'custom',
      hardwareConcurrency: profile.hardwareConcurrency,
      deviceMemory: profile.deviceMemory,
      sslFingerprint: true,
      portScanProtection: true,
      scanWhitelist: '',
      hardwareAcceleration: true,
      disableSandbox: false,
      startupParameters: '',
    },
    preferenceSettings: {
      syncWindowName: false,
      customBookmarks: false,
      syncBookmarks: false,
      syncHistory: false,
      syncTabs: false,
      syncCookies: false,
      syncExtensions: false,
      syncSavedPasswords: false,
      syncIndexedDB: false,
      syncLocalStorage: false,
      deleteCacheBeforeLaunch: false,
      deleteCookiesBeforeLaunch: false,
      deleteLocalStorageBeforeLaunch: false,
      randomFingerprintOnLaunch: true,
      showSavePasswordPrompt: true,
      stopOpenIfNetworkUnavailable: true,
      stopOpenIfIpChanges: true,
      stopOpenIfCountryChanges: true,
      openWorkbench: true,
      ipChangeReminder: true,
      enableGoogleLogin: true,
      urlBlacklist: [],
      urlWhitelist: [],
    },
    projectMetadata: {
      defaultProject: '',
      tags: [],
    },
  };
}
