//go:build go1.26

package sealedtrust

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

// Google's key set is signed by nobody: that it comes from Google rests on
// TLS, and so on the certificate authorities this file chooses. They are the
// system's own. Go also takes them from the files that SSL_CERT_FILE and
// SSL_CERT_DIR name, on every system since Go 1.27, and a sealing key must
// not rest on who may write to a program's environment.

var errNoAuthorities = errors.New("no certificate authorities of the system")

// systemAuthorities returns the system's own certificate authorities: nil for
// a system that verifies certificates itself.
func systemAuthorities() (*x509.CertPool, error) {
	switch runtime.GOOS {
	case "darwin", "ios", "windows":
		pool, err := x509.SystemCertPool()
		if err != nil || !verifiesItself(pool) {
			return nil, errNoAuthorities
		}
		return nil, nil
	}
	files, directories := authorityPlaces(runtime.GOOS)
	return readAuthorities(files, directories)
}

// verifiesItself reports whether pool stands for the system's own verifier.
// Such a pool lists no certificate and still differs from an empty one. One
// that was read from files, because the environment names some, lists what
// they hold.
func verifiesItself(pool *x509.CertPool) bool {
	return len(pool.Subjects()) == 0 && !pool.Equal(x509.NewCertPool()) //nolint:staticcheck // Subjects leaves the system's own out, which is what tells the two apart.
}

// authorityPlaces is where each system keeps its certificate authorities: the
// places that crypto/x509 reads when the environment names none.
func authorityPlaces(system string) (files, directories []string) {
	switch system {
	case "linux":
		files = []string{
			"/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Gentoo
			"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora, RHEL 6
			"/etc/ssl/ca-bundle.pem",                            // openSUSE
			"/etc/pki/tls/cacert.pem",                           // OpenELEC
			"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
			"/etc/ssl/cert.pem",                                 // Alpine Linux
		}
		directories = []string{
			"/etc/ssl/certs",     // SLES
			"/etc/pki/tls/certs", // Fedora, RHEL
		}
	case "android":
		directories = []string{"/system/etc/security/cacerts"}
	case "dragonfly", "freebsd", "netbsd", "openbsd":
		files = []string{
			"/usr/local/etc/ssl/cert.pem",            // FreeBSD
			"/etc/ssl/cert.pem",                      // OpenBSD
			"/usr/local/share/certs/ca-root-nss.crt", // DragonFly
			"/etc/openssl/certs/ca-certificates.crt", // NetBSD
		}
		directories = []string{
			"/etc/ssl/certs",         // FreeBSD 12.2 and later
			"/usr/local/share/certs", // FreeBSD
			"/etc/openssl/certs",     // NetBSD
		}
	case "illumos", "solaris":
		files = []string{
			"/etc/certs/ca-certificates.crt",     // Solaris 11.2 and later
			"/etc/ssl/certs/ca-certificates.crt", // SmartOS
			"/etc/ssl/cacert.pem",                // OmniOS
		}
		directories = []string{"/etc/certs/CA"}
	case "aix":
		files = []string{"/var/ssl/certs/ca-bundle.crt"}
		directories = []string{"/var/ssl/certs"}
	case "plan9":
		files = []string{"/sys/lib/tls/ca.pem"}
	}
	return files, directories
}

// readAuthorities reads the first of files that is there, and every file of
// directories. Without a certificate in any of them it fails.
func readAuthorities(files, directories []string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	found := false
	add := func(name string) bool {
		data, err := os.ReadFile(name) //nolint:gosec // The names are those of authorityPlaces.
		if err != nil {
			return false
		}
		found = pool.AppendCertsFromPEM(data) || found
		return true
	}
	for _, name := range files {
		if add(name) {
			break
		}
	}
	for _, directory := range directories {
		entries, err := os.ReadDir(directory)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			add(filepath.Join(directory, entry.Name()))
		}
	}
	if !found {
		return nil, errNoAuthorities
	}
	return pool, nil
}
