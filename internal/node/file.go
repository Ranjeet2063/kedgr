// Package node is kedgr node: an authenticated, filtered reverse proxy from the control agent to one server's Docker
// socket. It serves only the requests in nodeproto's allowlist, on Kedgr's own objects, and its own hello and host
// endpoints.
package node

import (
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"

	"kedgr/internal/listenaddr"
	"kedgr/internal/manifest"
	"kedgr/internal/strictjson"
	"kedgr/internal/trivy"
)

// DefaultDockerSocket is the Docker socket a node serves when node.json names none.
const DefaultDockerSocket = "/var/run/docker.sock"

// File is /etc/kedgr/node.json: what kedgr node serves. Decoded strictly (internal/strictjson); mode 0640 root:kedgr.
type File struct {
	Listen         string        `json:"listen"`                    // ADDRESS:PORT; the agent's listen rules (listenaddr.Check)
	DockerSocket   string        `json:"docker_socket"`             // default DefaultDockerSocket
	TokenDigest    string        `json:"token_digest"`              // nodeproto.TokenDigest of the node token
	ComposeCommand []string      `json:"compose_command,omitempty"` // 4d; default ["docker","compose"]
	Trivy          *trivy.Config `json:"trivy,omitempty"`
	Server         string        `json:"server,omitempty"`
}

// tokenDigest is the form of nodeproto.TokenDigest: 64 lowercase hex digits.
var tokenDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParseFile decodes and validates node.json bytes. An absent docker_socket defaults to DefaultDockerSocket.
func ParseFile(b []byte) (File, error) {
	var f File
	if err := strictjson.Unmarshal(b, &f); err != nil {
		return File{}, err
	}
	if f.DockerSocket == "" {
		f.DockerSocket = DefaultDockerSocket
	}
	if err := f.Validate(); err != nil {
		return File{}, err
	}
	return f, nil
}

// Validate checks a decoded node configuration.
func (f File) Validate() error {
	if err := listenaddr.Check(f.Listen); err != nil {
		return err
	}
	if !path.IsAbs(f.DockerSocket) {
		return errors.New("docker_socket must be an absolute path")
	}
	if !tokenDigest.MatchString(f.TokenDigest) {
		return errors.New("token_digest must be 64 lowercase hex digits")
	}
	if f.Server != "" && !manifest.ValidServerName(f.Server) {
		return errors.New("server must be a valid server name")
	}
	if f.Trivy != nil {
		if err := f.Trivy.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// LoadFile reads and checks node.json. An absent docker_socket is DefaultDockerSocket.
func LoadFile(file string) (File, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return File{}, err
	}
	f, err := ParseFile(b)
	if err != nil {
		return File{}, fmt.Errorf("node file %s: %w", file, err)
	}
	return f, nil
}
