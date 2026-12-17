import { ALLOWED_BATCH_SIZES, DEFAULT_SETTINGS, SEARCH_ENGINES } from '../shared/ollamaUtils';
import type { AppSettings, SearchEngineId } from '../shared/types';

const STORAGE_KEY = 'zenderbyte_xyz_settings_v1';

export function loadSettings(): AppSettings {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULT_SETTINGS };
    const parsed = JSON.parse(raw) as Partial<AppSettings>;
    const batchSize = (ALLOWED_BATCH_SIZES as readonly number[]).includes(parsed.batchSize ?? -1)
      ? (parsed.batchSize as AppSettings['batchSize'])
      : DEFAULT_SETTINGS.batchSize;
    const searchEngine: SearchEngineId =
      typeof parsed.searchEngine === 'string' &&
      Object.prototype.hasOwnProperty.call(SEARCH_ENGINES, parsed.searchEngine)
        ? (parsed.searchEngine as SearchEngineId)
        : DEFAULT_SETTINGS.searchEngine;

    return {
      ollamaUrl:
        typeof parsed.ollamaUrl === 'string' && parsed.ollamaUrl.trim()
          ? parsed.ollamaUrl
          : DEFAULT_SETTINGS.ollamaUrl,
      model:
        typeof parsed.model === 'string' && parsed.model.trim()
          ? parsed.model
          : DEFAULT_SETTINGS.model,
      includeStoppedServices:
        typeof parsed.includeStoppedServices === 'boolean'
          ? parsed.includeStoppedServices
          : DEFAULT_SETTINGS.includeStoppedServices,
      batchSize,
      searchEngine,
      customInstructions:
        typeof parsed.customInstructions === 'string'
          ? parsed.customInstructions.slice(0, 1500)
          : '',
    };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export function saveSettings(settings: AppSettings): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
  } catch {
    // Ignore storage quota / private mode failures
  }
}
