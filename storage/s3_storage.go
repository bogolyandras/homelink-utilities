package storage

import "fmt"

type S3Storage struct {
	Bucket string
}

func (s *S3Storage) ReadFile(path string) ([]byte, error) {
	return nil, fmt.Errorf("not implemented yet")
}

func (s *S3Storage) WriteFile(path string, data []byte) error {
	return fmt.Errorf("not implemented yet")
}

func (s *S3Storage) Exists(path string) (bool, error) {
	return false, fmt.Errorf("not implemented yet")
}

var _ Storage = (*S3Storage)(nil)
