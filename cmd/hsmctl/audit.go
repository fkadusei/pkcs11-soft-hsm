package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

func (c *managementClient) exportAudit(path string) error {
	file, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return errors.New("choose a new private audit export path")
	}
	ok := false
	defer func() {
		file.Close()
		if !ok {
			os.Remove(path)
		}
	}()
	request, e := http.NewRequest("GET", c.URL+"/api/v1/audit/export", nil)
	if e != nil {
		return e
	}
	request.Header.Set("Authorization", "Bearer "+c.Secret)
	response, e := c.HTTP.Do(request)
	if e != nil {
		return errors.New("audit export request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("audit export rejected (HTTP %d)", response.StatusCode)
	}
	const maximum = 256 << 20
	count, e := io.Copy(file, io.LimitReader(response.Body, maximum+1))
	if e != nil || count > maximum {
		return errors.New("audit export incomplete or exceeds 256 MiB limit")
	}
	if e = file.Sync(); e != nil {
		return e
	}
	if e = file.Close(); e != nil {
		return e
	}
	directory, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	e = directory.Sync()
	directory.Close()
	if e != nil {
		return e
	}
	ok = true
	fmt.Println("Audit export saved privately. Verify it against an independently configured witness before relying on it.")
	return nil
}
