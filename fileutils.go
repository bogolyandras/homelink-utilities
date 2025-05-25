package main

import (
	"fmt"
	"os"
)

func ensureDirectoryExists(dirPath string, permissions os.FileMode) error {
	err := os.MkdirAll(dirPath, permissions)
	if err != nil {
		return fmt.Errorf("failed to create directory %s: %w", dirPath, err)
	}
	return nil
}

type DecodeData[T, R any] func(T) (R, error)
type GenerateData[R any] func() (R, error)
type EncodeData[R any] func(R) ([]byte, error)

func readOrGenerateAndWriteFile[R any](
	path string,
	decodeFunction DecodeData[[]byte, R],
	generateFunction GenerateData[R],
	encodeFunction EncodeData[R],
) (rr R, err error) {
	var zero R

	//Attempt to read an existing file
	fileData, err := os.ReadFile(path)
	if err == nil {
		//Return if read was successful
		r, err := decodeFunction(fileData)
		if err != nil {
			return zero, err
		}
		return r, nil
	}

	// If the error is not "file not exists", return the error
	if !os.IsNotExist(err) {
		return zero, fmt.Errorf("error reading file: %w", err)
	}

	// If the file does not exist, let's generate a new one
	r, err := generateFunction()
	if err != nil {
		return zero, err
	}

	// Create a file for the private key
	keyFile, err := os.Create(path)
	if err != nil {
		return zero, fmt.Errorf("failed to key file: %w", err)
	}

	// Close the file when the function returns
	defer func(keyFile *os.File) {
		err = keyFile.Close()
	}(keyFile)

	// Encode the data
	rBytes, err := encodeFunction(r)
	if err != nil {
		return zero, fmt.Errorf("faied to write data to file: %w", err)
	}

	_, err = keyFile.Write(rBytes)

	return r, nil
}
