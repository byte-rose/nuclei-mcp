package templates

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTemplateManager(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "templates")
	assert.NoError(t, err)
	defer os.RemoveAll(tmpDir)

	tm, err := NewTemplateManager(tmpDir)
	assert.NoError(t, err)

	// Test case: AddTemplate
	err = tm.AddTemplate("test.yaml", []byte("id: test"))
	assert.NoError(t, err)

	// Verify file content
	content, err := os.ReadFile(filepath.Join(tmpDir, "test.yaml"))
	assert.NoError(t, err)
	assert.Equal(t, []byte("id: test"), content)

	// Test case: ListTemplates
	templates, err := tm.ListTemplates()
	assert.NoError(t, err)
	assert.Contains(t, templates, "test.yaml")

	// Test case: GetTemplate
	got, err := tm.GetTemplate("test.yaml")
	assert.NoError(t, err)
	assert.Equal(t, []byte("id: test"), got)

	// Test case: GetTemplate non-existent
	_, err = tm.GetTemplate("non-existent.yaml")
	assert.Error(t, err)
}
