package scanner

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nuclei-mcp/pkg/cache"
	"nuclei-mcp/pkg/logging"

	"github.com/stretchr/testify/assert"
)

func TestScannerService_CreateCacheKey(t *testing.T) {
	cacheImpl := cache.NewNoopCache()
	logPath := filepath.Join(os.TempDir(), "test.log")
	logger, _ := logging.NewConsoleLogger(logPath)
	defer logger.Close()

	service := NewScannerService(cacheImpl, logger, "templates", "basic.yaml")

	key := service.CreateCacheKey("example.com", "info", "http")
	assert.Equal(t, "example.com:info:http", key)
}

func TestScannerService_Scan(t *testing.T) {
	// Mocking Nuclei engine is hard as it depends on external templates and network.
	// So we will just test that the service handles basic logic and caching.
	// For actual scanning, we'd need integration tests.

	logPath := filepath.Join(os.TempDir(), "test.log")
	logger, _ := logging.NewConsoleLogger(logPath)
	defer logger.Close()

	mockCache := cache.NewResultCache(1*time.Minute, log.New(os.Stdout, "TEST", log.LstdFlags))
	service := NewScannerService(mockCache, logger, "templates", "basic.yaml")

	// Pre-populate cache to test cache hit
	result := cache.ScanResult{
		Target:   "example.com",
		ScanTime: time.Now(),
	}
	key := service.CreateCacheKey("example.com", "info", "http")
	mockCache.Set(key, result)

	got, err := service.Scan("example.com", "info", "http", nil)
	assert.NoError(t, err)
	assert.Equal(t, "example.com", got.Target)

	// Test cache hit with templates
	keyWithTemplate := service.CreateCacheKey("example.com", "info", "http") + ":test-template"
	mockCache.Set(keyWithTemplate, result)
	got, err = service.Scan("example.com", "info", "http", []string{"test-template"})
	assert.NoError(t, err)
	assert.Equal(t, "example.com", got.Target)
}

func TestScannerService_ThreadSafeScan(t *testing.T) {
	logPath := filepath.Join(os.TempDir(), "test.log")
	logger, _ := logging.NewConsoleLogger(logPath)
	defer logger.Close()

	mockCache := cache.NewResultCache(1*time.Minute, log.New(os.Stdout, "TEST", log.LstdFlags))
	service := NewScannerService(mockCache, logger, "templates", "basic.yaml")

	// Pre-populate cache to test cache hit
	result := cache.ScanResult{
		Target:   "example.com",
		ScanTime: time.Now(),
	}
	key := service.CreateCacheKey("example.com", "info", "http")
	mockCache.Set(key, result)

	got, err := service.ThreadSafeScan(context.TODO(), "example.com", "info", "http", nil)
	assert.NoError(t, err)
	assert.Equal(t, "example.com", got.Target)
}

func TestScannerService_BasicScan(t *testing.T) {
	logPath := filepath.Join(os.TempDir(), "test.log")
	logger, _ := logging.NewConsoleLogger(logPath)
	defer logger.Close()

	mockCache := cache.NewResultCache(1*time.Minute, log.New(os.Stdout, "TEST", log.LstdFlags))
	service := NewScannerService(mockCache, logger, "templates", "basic.yaml")

	// Pre-populate cache to test cache hit
	result := cache.ScanResult{
		Target:   "example.com",
		ScanTime: time.Now(),
	}
	key := "basic:example.com"
	mockCache.Set(key, result)

	got, err := service.BasicScan("example.com")
	assert.NoError(t, err)
	assert.Equal(t, "example.com", got.Target)
}

func TestScannerService_GetAll(t *testing.T) {
	logPath := filepath.Join(os.TempDir(), "test.log")
	logger, _ := logging.NewConsoleLogger(logPath)
	defer logger.Close()

	mockCache := cache.NewResultCache(1*time.Minute, log.New(os.Stdout, "TEST", log.LstdFlags))
	service := NewScannerService(mockCache, logger, "templates", "basic.yaml")

	result := cache.ScanResult{
		Target:   "example.com",
		ScanTime: time.Now(),
	}
	mockCache.Set("key1", result)

	all := service.GetAll()
	assert.Len(t, all, 1)
}
