package main

import (
	"fmt"
	"path/filepath"
)

func main() {

	err := generateStructure()
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}

	fmt.Printf("Keys have been generated")
}

func generateStructure() error {
	dirPath := filepath.Join(".", "cert_dir")
	if err := ensureDirectoryExists(dirPath, 0755); err != nil {
		return err
	}

	privateKey, err := readOrGeneratePrivateKey(filepath.Join(dirPath, "main.pem"))
	if err != nil {
		return err
	}

	err = readOrGenerateSelfSignedCertificate(filepath.Join(dirPath, "main.crt"), privateKey)
	if err != nil {
		return err
	}
	return nil
}
