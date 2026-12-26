package main

import (
	"context"
	"crypto/x509"
	_ "embed"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type CacheEntry struct {
	Value     string
	CreatedAt time.Time
}

var (
	cache      = make(map[string]CacheEntry) // main domain -> upstream proxy
	userCache  = make(map[string]string)
	cacheMu    sync.RWMutex
	inProgress sync.Map // key: domain, value: chan struct{}
	recheckMu  sync.Mutex
	rechecks   = make(map[string][]time.Time) // main domain -> recent recheck starts
	certPool   *x509.CertPool
	cfg        Config
)

const levelTrace slog.Level = -8

func logTrace(message string, args ...any) {
	slog.Log(context.Background(), levelTrace, message, args...)
}

func configureLogging(levelName string) error {
	var level slog.Level
	if strings.EqualFold(levelName, "trace") {
		level = levelTrace
	} else if levelName != "" {
		if err := level.UnmarshalText([]byte(levelName)); err != nil {
			return fmt.Errorf("invalid logging.level %q: %w", levelName, err)
		}
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.LevelKey && a.Value.Any() == levelTrace {
				return slog.String(slog.LevelKey, "TRACE")
			}
			return a
		},
	})))
	return nil
}

func loadCerts(dir string) *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			slog.Debug("CA directory does not exist - skipping", "directory", dir)
			return pool
		}
		slog.Error("Failed to read CA directory", "directory", dir, "error", err)
		return pool
	}

	added := 0
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		ext := filepath.Ext(file.Name())
		if ext != ".crt" && ext != ".pem" {
			continue
		}

		data, err := os.ReadFile(filepath.Join(dir, file.Name()))
		if err != nil {
			slog.Error("Failed to read certificate", "file", file.Name(), "error", err)
			continue
		}

		if pool.AppendCertsFromPEM(data) {
			added++
		} else {
			slog.Warn("Failed to append certificate", "file", file.Name())
		}
	}

	if added > 0 {
		slog.Info("Loaded custom certificates", "count", added, "directory", dir)
	} else {
		slog.Debug("No custom certificates found", "directory", dir)
	}

	return pool
}

func main() {
	cfg, err := LoadConfig("config.yml")
	if err != nil {
		slog.Error("Failed to load configuration", "error", err)
		os.Exit(1)
	}
	if err := configureLogging(cfg.Logging.Level); err != nil {
		slog.Error("Failed to configure logging", "error", err)
		os.Exit(1)
	}
	for _, p := range cfg.Proxies {
		slog.Info("Configured proxy", "proxy", p.URL, "blacklist", p.Blacklist, "whitelist", p.Whitelist)
	}
	loadCache()
	certPool = loadCerts(cfg.Server.CertPath)

	go func() {
		ticker := time.NewTicker(cfg.Cache.SaveTime)
		defer ticker.Stop()

		for {
			<-ticker.C
			saveCache()
		}
	}()

	go func() {
		ticker := time.NewTicker(cfg.Cache.CleanupInterval)
		defer ticker.Stop()

		for {
			<-ticker.C
			cacheCleanup(cfg.Cache.MaxAge)
		}
	}()

	server := &http.Server{
		Addr:    fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port),
		Handler: http.HandlerFunc(handleConnection),
	}

	slog.Info("Proxy server listening", "address", server.Addr)
	if err := server.ListenAndServe(); err != nil {
		slog.Error("Proxy server stopped", "error", err)
		os.Exit(1)
	}
}
