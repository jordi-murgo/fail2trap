package terminator

import (
	"fmt"
	"net"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// AgentSigner returns a signer whose private key lives in an ssh-agent. Every
// signature is a request to the agent, so the key material never enters this
// process (and therefore never enters the sandbox this runs in).
//
// Load only the host key into a dedicated agent, or select it here by its
// SHA256 fingerprint (as printed by `ssh-keygen -lf`).
func AgentSigner(socket, fingerprint string) (ssh.Signer, error) {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return nil, fmt.Errorf("dial agent %q: %w", socket, err)
	}
	signers, err := agent.NewClient(conn).Signers()
	if err != nil {
		return nil, fmt.Errorf("list agent identities: %w", err)
	}
	if len(signers) == 0 {
		return nil, fmt.Errorf("agent %q has no identities", socket)
	}
	if fingerprint == "" {
		return signers[0], nil
	}
	for _, s := range signers {
		if Fingerprint(s.PublicKey()) == fingerprint {
			return s, nil
		}
	}
	return nil, fmt.Errorf("no agent identity matches fingerprint %q", fingerprint)
}

// Fingerprint is the SHA256 fingerprint of a public key, in ssh-keygen format.
func Fingerprint(pub ssh.PublicKey) string {
	return ssh.FingerprintSHA256(pub)
}
