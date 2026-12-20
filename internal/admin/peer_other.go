//go:build !linux

package admin

import (
	"net"
	"os"
)

func peerUID(net.Conn) (uint32, error)                { return 0, ErrUnsupported }
func connectionRefused(error) bool                    { return false }
func fileOwner(os.FileInfo) (uint32, bool)            { return 0, false }
func fileIdentity(os.FileInfo) (socketIdentity, bool) { return socketIdentity{}, false }
