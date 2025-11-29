package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"testing"
	"time"

	"nuclei-mcp/pkg/cache"
	"nuclei-mcp/pkg/scanner"
	"nuclei-mcp/pkg/templates"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// MockScannerService
type MockScannerService struct {
	mock.Mock
}

func (m *MockScannerService) CreateCacheKey(target string, severity string, protocols string) string {
	args := m.Called(target, severity, protocols)
	return args.String(0)
}

func (m *MockScannerService) Scan(target string, severity string, protocols string, templateIDs []string) (cache.ScanResult, error) {
	args := m.Called(target, severity, protocols, templateIDs)
	return args.Get(0).(cache.ScanResult), args.Error(1)
}

func (m *MockScannerService) ThreadSafeScan(ctx context.Context, target string, severity string, protocols string, templateIDs []string) (cache.ScanResult, error) {
	args := m.Called(ctx, target, severity, protocols, templateIDs)
	return args.Get(0).(cache.ScanResult), args.Error(1)
}

func (m *MockScannerService) BasicScan(target string) (cache.ScanResult, error) {
	args := m.Called(target)
	return args.Get(0).(cache.ScanResult), args.Error(1)
}

func (m *MockScannerService) GetAll() []cache.ScanResult {
	args := m.Called()
	return args.Get(0).([]cache.ScanResult)
}

var _ scanner.ScannerServiceInterface = (*MockScannerService)(nil)

// MockTemplateManager
type MockTemplateManager struct {
	mock.Mock
}

func (m *MockTemplateManager) AddTemplate(name string, content []byte) error {
	args := m.Called(name, content)
	return args.Error(0)
}

func (m *MockTemplateManager) ListTemplates() ([]string, error) {
	args := m.Called()
	return args.Get(0).([]string), args.Error(1)
}

func (m *MockTemplateManager) GetTemplate(name string) ([]byte, error) {
	args := m.Called(name)
	return args.Get(0).([]byte), args.Error(1)
}

var _ templates.TemplateManager = (*MockTemplateManager)(nil)

func TestNewNucleiMCPServer(t *testing.T) {
	mockScanner := new(MockScannerService)
	mockTemplateManager := new(MockTemplateManager)
	logger := log.New(os.Stdout, "TEST: ", log.LstdFlags)

	server := NewNucleiMCPServer(mockScanner, logger, mockTemplateManager)
	assert.NotNil(t, server)
}

func TestHandleNucleiScanTool(t *testing.T) {
	mockScanner := new(MockScannerService)
	logger := log.New(os.Stdout, "TEST: ", log.LstdFlags)

	ctx := context.TODO()

	// Test case: successful scan
	mockScanner.On("Scan", "example.com", "info", "http,https", []string(nil)).Return(cache.ScanResult{
		Target: "example.com",
		Findings: []*output.ResultEvent{
			{
				Info: model.Info{
					Name:        "Test Vulnerability",
					Description: "A test vulnerability",
					SeverityHolder: severity.Holder{
						Severity: severity.Low,
					},
				},
				Host: "http://example.com",
			},
		},
	}, nil)

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "nuclei_scan",
			Arguments: map[string]interface{}{
				"target": "example.com",
			},
		},
	}

	result, err := HandleNucleiScanTool(ctx, req, mockScanner, logger)
	assert.NoError(t, err)
	assert.NotNil(t, result)
	assert.Contains(t, result.Content[0].(mcp.TextContent).Text, "Found 1 vulnerabilities")
	assert.Contains(t, result.Content[0].(mcp.TextContent).Text, "Test Vulnerability")

	// Test case: missing target
	req = mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "nuclei_scan",
			Arguments: map[string]interface{}{},
		},
	}
	result, err = HandleNucleiScanTool(ctx, req, mockScanner, logger)
	assert.Error(t, err)
	assert.Equal(t, "missing target parameter", err.Error())

	// Test case: scan error
	mockScanner.On("Scan", "fail.com", "info", "http,https", []string(nil)).Return(cache.ScanResult{}, errors.New("scan failed"))
	req = mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "nuclei_scan",
			Arguments: map[string]interface{}{
				"target": "fail.com",
			},
		},
	}
	result, err = HandleNucleiScanTool(ctx, req, mockScanner, logger)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "scan failed")

	// Test case: thread-safe scan
	mockScanner.On("ThreadSafeScan", ctx, "threadsafe.com", "info", "http,https", []string(nil)).Return(cache.ScanResult{
		Target:   "threadsafe.com",
		Findings: []*output.ResultEvent{},
	}, nil)

	req = mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "nuclei_scan",
			Arguments: map[string]interface{}{
				"target":      "threadsafe.com",
				"thread_safe": true,
			},
		},
	}
	result, err = HandleNucleiScanTool(ctx, req, mockScanner, logger)
	assert.NoError(t, err)
	assert.Contains(t, result.Content[0].(mcp.TextContent).Text, "No vulnerabilities found")
}

func TestHandleBasicScanTool(t *testing.T) {
	mockScanner := new(MockScannerService)
	logger := log.New(os.Stdout, "TEST: ", log.LstdFlags)

	ctx := context.TODO()

	// Test case: successful basic scan
	mockScanner.On("BasicScan", "example.com").Return(cache.ScanResult{
		Target:   "example.com",
		ScanTime: time.Now(),
		Findings: []*output.ResultEvent{},
	}, nil)

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "basic_scan",
			Arguments: map[string]interface{}{
				"target": "example.com",
			},
		},
	}

	result, err := HandleBasicScanTool(ctx, req, mockScanner, logger)
	assert.NoError(t, err)
	assert.NotNil(t, result)

	var response map[string]interface{}
	err = json.Unmarshal([]byte(result.Content[0].(mcp.TextContent).Text), &response)
	assert.NoError(t, err)
	assert.Equal(t, "example.com", response["target"])

	// Test case: missing target
	req = mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "basic_scan",
			Arguments: map[string]interface{}{},
		},
	}
	result, err = HandleBasicScanTool(ctx, req, mockScanner, logger)
	assert.Error(t, err)
	assert.Equal(t, "missing target parameter", err.Error())
}

func TestHandleVulnerabilityResource(t *testing.T) {
	mockScanner := new(MockScannerService)
	logger := log.New(os.Stdout, "TEST: ", log.LstdFlags)
	ctx := context.TODO()

	mockScanner.On("GetAll").Return([]cache.ScanResult{
		{
			Target:   "example.com",
			ScanTime: time.Now(),
			Findings: []*output.ResultEvent{},
		},
	})

	req := mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{
			URI: "vulnerabilities",
		},
	}

	result, err := HandleVulnerabilityResource(ctx, req, mockScanner, logger)
	assert.NoError(t, err)
	assert.Len(t, result, 1)
	assert.Equal(t, "vulnerabilities", result[0].(mcp.TextResourceContents).URI)
}

func TestHandleAddTemplate(t *testing.T) {
	mockTemplateManager := new(MockTemplateManager)
	ctx := context.TODO()

	mockTemplateManager.On("AddTemplate", "test.yaml", []byte("content")).Return(nil)

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "add_template",
			Arguments: map[string]interface{}{
				"name":    "test.yaml",
				"content": "content",
			},
		},
	}

	result, err := HandleAddTemplate(ctx, req, mockTemplateManager)
	assert.NoError(t, err)
	assert.Contains(t, result.Content[0].(mcp.TextContent).Text, "Template 'test.yaml' added successfully")
}

func TestHandleListTemplates(t *testing.T) {
	mockTemplateManager := new(MockTemplateManager)
	ctx := context.TODO()

	mockTemplateManager.On("ListTemplates").Return([]string{"template1.yaml", "template2.yaml"}, nil)

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "list_templates",
		},
	}

	result, err := HandleListTemplates(ctx, req, mockTemplateManager)
	assert.NoError(t, err)
	assert.Contains(t, result.Content[0].(mcp.TextContent).Text, "template1.yaml")
	assert.Contains(t, result.Content[0].(mcp.TextContent).Text, "template2.yaml")
}

func TestHandleGetTemplate(t *testing.T) {
	mockTemplateManager := new(MockTemplateManager)
	ctx := context.TODO()

	mockTemplateManager.On("GetTemplate", "test.yaml").Return([]byte("content"), nil)

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "get_template",
			Arguments: map[string]interface{}{
				"name": "test.yaml",
			},
		},
	}

	result, err := HandleGetTemplate(ctx, req, mockTemplateManager)
	assert.NoError(t, err)
	assert.Equal(t, "content", result.Content[0].(mcp.TextContent).Text)
}
