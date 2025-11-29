package cache

import (
	"log"
	"os"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/assert"
)

func TestResultCache(t *testing.T) {
	logger := log.New(os.Stdout, "TEST: ", log.LstdFlags)
	cache := NewResultCache(1*time.Second, logger)

	// Test case: set and get
	result := ScanResult{
		Target:   "example.com",
		ScanTime: time.Now(),
		Findings: []*output.ResultEvent{},
	}
	cache.Set("key1", result)

	got, found := cache.Get("key1")
	assert.True(t, found)
	assert.Equal(t, result, got)

	// Test case: not found
	_, found = cache.Get("non-existent")
	assert.False(t, found)

	// Test case: expiry
	time.Sleep(2 * time.Second)
	_, found = cache.Get("key1")
	assert.False(t, found)

	// Test case: GetAll
	// Update result.ScanTime to avoid expiration
	result.ScanTime = time.Now()
	cache.Set("key2", result)
	cache.Set("key3", result)
	all := cache.GetAll()
	assert.Len(t, all, 2)
}

func TestNoopCache(t *testing.T) {
	cache := NewNoopCache()

	// Test case: set and get
	result := ScanResult{
		Target:   "example.com",
		ScanTime: time.Now(),
		Findings: []*output.ResultEvent{},
	}
	cache.Set("key1", result)

	_, found := cache.Get("key1")
	assert.False(t, found)

	// Test case: GetAll
	all := cache.GetAll()
	assert.Nil(t, all)
}
