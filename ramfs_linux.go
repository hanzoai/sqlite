//go:build linux

package sqlite

import "golang.org/x/sys/unix"

// isRAMBacked reports whether dir resides on a memory-backed filesystem — tmpfs or
// ramfs — so a plaintext file written there lives in RAM and never reaches
// persistent storage. It is how the pure-Go SQLCipher envelope refuses to
// materialise a decrypted database anywhere it could be read from a disk snapshot.
func isRAMBacked(dir string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return false
	}
	return st.Type == unix.TMPFS_MAGIC || st.Type == unix.RAMFS_MAGIC
}

// availableBytes returns the number of free bytes available to unprivileged
// processes on the filesystem containing dir.
func availableBytes(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, nil
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}
