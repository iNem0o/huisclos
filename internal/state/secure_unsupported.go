//go:build !linux

package state

import "os"

func privatePath(string, bool) (string, error) { return "", ErrUnsupported }
func pathLock(string) (*os.File, error)        { return nil, ErrUnsupported }
func reserve(string) (*os.File, error)         { return nil, ErrUnsupported }
func openPrivateRead(string) (*os.File, error) { return nil, ErrUnsupported }
func unlock(*os.File) error                    { return ErrUnsupported }
func publishNoReplace(string, string) error    { return ErrUnsupported }
