package main

import (
	"encoding/json"
	"log/slog"
	"os"
	"time"
)

type CacheResult struct {
	Value   string
	Found   bool
	Expired bool
}

func cacheSet(key, value string) {
	cacheMu.Lock()
	cache[key] = CacheEntry{
		Value:     value,
		CreatedAt: time.Now(),
	}
	cacheMu.Unlock()
}

func cacheGet(key string) CacheResult {
	cacheMu.RLock()
	entry, ok := cache[key]
	cacheMu.RUnlock()

	if !ok {
		return CacheResult{}
	}

	return CacheResult{
		Value:   entry.Value,
		Found:   true,
		Expired: time.Since(entry.CreatedAt) > cfg.Cache.TTL,
	}
}

// Загружаем кэш с диска
func loadCache() {
	f, err := os.Open(cfg.Server.CacheFile)
	if err != nil {
		if os.IsNotExist(err) {
			slog.Debug("No cache file found, starting fresh", "file", cfg.Server.CacheFile)
		} else {
			slog.Error("Failed to open cache file", "file", cfg.Server.CacheFile, "error", err)
		}
	} else {
		defer f.Close()
		if err := json.NewDecoder(f).Decode(&cache); err != nil {
			slog.Warn("Failed to decode cache, continuing without a complete persisted cache", "file", cfg.Server.CacheFile, "error", err)
		} else {
			slog.Info("Loaded cache from disk")
		}
	}

	uf, err := os.Open(cfg.Server.UserCacheFile)
	if err != nil {
		if os.IsNotExist(err) {
			slog.Debug("User cache file not found, skipping", "file", cfg.Server.UserCacheFile)
		} else {
			slog.Error("Failed to open user cache file", "file", cfg.Server.UserCacheFile, "error", err)
		}
		return
	}
	defer uf.Close()

	if err := json.NewDecoder(uf).Decode(&userCache); err != nil {
		slog.Error("Failed to decode user.json", "error", err)
		return
	}

	// Объединяем: данные из user.json имеют приоритет
	for k, v := range userCache {
		cache[k] = CacheEntry{
			Value:     v,
			CreatedAt: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), // или другое время
		}
	}

	slog.Info("Cache loaded", "entries", len(cache))

}

// Сохраняем кэш на диск
func saveCache() {
	cacheMu.RLock()
	defer cacheMu.RUnlock()
	f, err := os.Create(cfg.Server.CacheFile)
	if err != nil {
		slog.Error("Failed to save cache", "error", err)
		return
	}
	defer f.Close()
	if err := json.NewEncoder(f).Encode(cache); err != nil {
		slog.Error("Failed to write cache", "file", cfg.Server.CacheFile, "error", err)
	}
}

func cacheCleanup(maxAge time.Duration) {
	cacheMu.Lock()

	newCache := make(map[string]CacheEntry, len(cache))
	for k, v := range cache {
		if time.Since(v.CreatedAt) <= maxAge {
			newCache[k] = v
		}
	}

	cache = newCache
	cacheMu.Unlock()
}
