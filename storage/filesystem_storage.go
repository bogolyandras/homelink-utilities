package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type FileSystemStorage struct {
	BasePath string
}

func (s *FileSystemStorage) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.BasePath, path))
}

func (s *FileSystemStorage) WriteFile(path string, data []byte) error {
	fullPath := filepath.Join(s.BasePath, path)

	if err := os.MkdirAll(filepath.Dir(fullPath), 0700); err != nil {
		return fmt.Errorf("create directories for %q: %w", fullPath, err)
	}

	if err := os.WriteFile(fullPath, data, 0600); err != nil {
		return fmt.Errorf("write file %q: %w", fullPath, err)
	}

	return nil
}

func (s *FileSystemStorage) Exists(path string) (bool, error) {
	_, err := os.Stat(filepath.Join(s.BasePath, path))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	// Some other error (permission denied, I/O error, etc.)
	return false, err
}

func NewFileSystemStorage(basePath string) (*FileSystemStorage, error) {
	// Create the base directory if it doesn't exist
	if err := os.MkdirAll(basePath, 0755); err != nil {
		return nil, err
	}

	return &FileSystemStorage{
		BasePath: basePath,
	}, nil
}

var _ Storage = (*FileSystemStorage)(nil)
