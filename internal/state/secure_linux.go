//go:build linux

package state

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// PrivatePath validates every existing component without following symlinks.
// The immediate parent belongs to the server UID and has exact mode 0700.
// Ancestors must be owned by root/the server UID and not writable by untrusted
// users. Sticky shared directories (for example /tmp) are allowed.
func privatePath(path string, createParent bool) (string, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", ErrUnsafePath
	}
	absolute, err := filepath.Abs(path)
	if err != nil || filepath.Base(absolute) == "." || filepath.Base(absolute) == string(filepath.Separator) {
		return "", ErrUnsafePath
	}
	parent := filepath.Dir(absolute)
	if strings.HasPrefix(filepath.Base(absolute), ".pending-") || strings.HasPrefix(filepath.Base(absolute), ".restore-") {
		return "", ErrUnsafePath
	}
	if createParent {
		if err := noSymlinkComponents(filepath.Dir(parent)); err != nil {
			return "", err
		}
		if err := os.Mkdir(parent, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	if err := noSymlinkComponents(parent); err != nil {
		return "", err
	}
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return "", ErrUnsafePath
	}
	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", ErrUnsafePath
	}
	defer unix.Close(fd)
	var owner unix.Stat_t
	if err := unix.Fstat(fd, &owner); err != nil || owner.Uid != uint32(os.Geteuid()) || owner.Mode&0o7777 != 0o700 {
		return "", ErrUnsafePath
	}
	return absolute, nil
}

func noSymlinkComponents(path string) error {
	current := string(filepath.Separator)
	if err := safeDirectory(current); err != nil {
		return err
	}
	for _, part := range strings.Split(strings.TrimPrefix(filepath.Clean(path), string(filepath.Separator)), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		if err := safeDirectory(current); err != nil {
			return err
		}
	}
	return nil
}

func safeDirectory(path string) error {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR ||
		(st.Uid != 0 && st.Uid != uint32(os.Geteuid())) ||
		(st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0) {
		return ErrUnsafePath
	}
	return nil
}

func privateFile(path string, flags int) (*os.File, error) {
	fd, err := unix.Open(path, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.EEXIST) {
			return nil, ErrExists
		}
		if errors.Is(err, unix.ENOENT) {
			return nil, ErrNotFound
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, ErrUnsafePath
		}
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Mode&0o7777 != 0o600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		unix.Close(fd)
		return nil, ErrUnsafePath
	}
	return os.NewFile(uintptr(fd), path), nil
}

func pathLock(path string) (*os.File, error) {
	f, err := privateFile(path+".lock", unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return f, nil
}

func reserve(path string) (*os.File, error) {
	return privateFile(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
}

func openPrivateRead(path string) (*os.File, error) {
	return privateFile(path, unix.O_RDONLY)
}

func publishNoReplace(source, destination string) error {
	err := unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EEXIST) {
		return ErrExists
	}
	return err
}

func unlock(f *os.File) error {
	if f == nil {
		return nil
	}
	err := unix.Flock(int(f.Fd()), unix.LOCK_UN)
	return errors.Join(err, f.Close())
}
