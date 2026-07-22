package storage

import "fmt"

type BunnyStorage struct {
	storageId string
}

func (s *BunnyStorage) ReadFile(path string) ([]byte, error) {
	return nil, fmt.Errorf("not implemented yet")
}

func (s *BunnyStorage) WriteFile(path string, data []byte) error {
	return fmt.Errorf("not implemented yet")
}

func (s *BunnyStorage) Exists(path string) (bool, error) {
	return false, fmt.Errorf("not implemented yet")
}

var _ Storage = (*BunnyStorage)(nil)
