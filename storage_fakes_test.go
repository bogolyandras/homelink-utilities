package main

import (
	"errors"

	"homelink-utilities/storage"
)

type memoryStorage struct {
	files map[string][]byte
}

func newMemoryStorage() *memoryStorage {
	return &memoryStorage{files: make(map[string][]byte)}
}

func (m *memoryStorage) ReadFile(path string) ([]byte, error) {
	data, ok := m.files[path]
	if !ok {
		return nil, errors.New("file not found: " + path)
	}
	return data, nil
}

func (m *memoryStorage) WriteFile(path string, data []byte) error {
	m.files[path] = data
	return nil
}

func (m *memoryStorage) Exists(path string) (bool, error) {
	_, ok := m.files[path]
	return ok, nil
}

var _ storage.Storage = (*memoryStorage)(nil)

type erroringStorage struct{}

func (erroringStorage) ReadFile(string) ([]byte, error) { return nil, errors.New("read failed") }
func (erroringStorage) WriteFile(string, []byte) error  { return errors.New("write failed") }
func (erroringStorage) Exists(string) (bool, error)     { return false, errors.New("exists failed") }

var _ storage.Storage = erroringStorage{}
