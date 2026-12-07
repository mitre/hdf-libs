package hdfparsers_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	hdfparsers "github.com/mitre/hdf-libs/hdf-parsers/go/v3"
)

func TestLegacyDependencyLocation(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"a remote URL is returned unchanged", "https://github.com/org/x.git", "https://github.com/org/x.git"},
		{"a POSIX path is already a uri-reference", "/opt/profiles/x", "/opt/profiles/x"},
		{"a relative path is already a uri-reference", "../sibling", "../sibling"},
		{"a drive-letter path takes the RFC 8089 file form", `C:\profiles\x`, "file:///C:/profiles/x"},
		{"a UNC path takes the file form without the triple slash", `\\share\profiles`, "file://share/profiles"},
		{"a space is percent-encoded", "/opt/my profiles/x", "/opt/my%20profiles/x"},
		{"an existing escape survives", "/opt/a%20b", "/opt/a%20b"},
		{"a bare percent is itself illegal and is encoded", "/opt/100%", "/opt/100%25"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, hdfparsers.LegacyDependencyLocation(tc.in))
		})
	}
}

func TestLegacyGitLocation(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"an scp-style remote becomes its ssh form", "git@github.com:org/x.git", "ssh://git@github.com/org/x.git"},
		{"an scp remote without a user still converts", "github.com:org/x.git", "ssh://github.com/org/x.git"},
		{"a drive letter is not a host", `C:\profiles\x`, "file:///C:/profiles/x"},
		{"an https remote is untouched", "https://github.com/org/x.git", "https://github.com/org/x.git"},
		{"an ssh url is already valid", "ssh://git@github.com/org/x.git", "ssh://git@github.com/org/x.git"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, hdfparsers.LegacyGitLocation(tc.in))
		})
	}
}
